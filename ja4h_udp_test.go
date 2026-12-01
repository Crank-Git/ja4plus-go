package ja4plus

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// ssdpUDPPort is the one UDP port that Wireshark routes to its HTTP message reader.
// `packet-http.c` registers it with `dissector_add_uint_with_preference("udp.port",
// UDP_PORT_SSDP, ssdp_handle)`, and `udp.port` matches either end of the datagram.
const ssdpUDPPort = 1900

// ssdpMSearch is the request of `latest.pcapng` frame 5. It carries no cookie.
const ssdpMSearch = "M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 1\r\n" +
	"ST: ssdp:all\r\n\r\n"

func buildUDPPacketWithPayload(t testing.TB, srcPort, dstPort uint16, payload []byte) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		SrcIP:    net.IP{192, 168, 1, 1},
		DstIP:    net.IP{239, 255, 255, 250},
		Protocol: layers.IPProtocolUDP,
		Version:  4,
		TTL:      4,
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("failed to serialize packet: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// #895 reverses ruling #441: the dissector fingerprints an SSDP request, so the library does
// too. The port's issue is Crank-Git/ja4plus#824.
func TestJA4H_ReadsAnSSDPSearchRequestOverUDP(t *testing.T) {
	const want = "ms11nn040000_a3c882e23515_000000000000_000000000000"
	const wantRaw = "ms11nn040000_HOST,MAN,MX,ST__"
	packet := buildUDPPacketWithPayload(t, 60394, ssdpUDPPort, []byte(ssdpMSearch))
	results, err := NewJA4H().ProcessPacket(packet)
	if err != nil || len(results) != 1 {
		t.Fatalf("got %d results and error %v, want one result", len(results), err)
	}
	r := results[0]
	if r.Fingerprint != want {
		t.Errorf("fingerprint: got %q, want %q", r.Fingerprint, want)
	}
	if r.Raw != wantRaw || r.RawOriginalOrder != wantRaw {
		t.Errorf("raw forms: got %q and %q, want %q", r.Raw, r.RawOriginalOrder, wantRaw)
	}
	if r.SrcPort != 60394 || r.DstPort != ssdpUDPPort {
		t.Errorf("ports: got %d and %d", r.SrcPort, r.DstPort)
	}
	if got := ComputeJA4H(packet); got != want {
		t.Errorf("ComputeJA4H: got %q, want %q", got, want)
	}
}

func TestJA4H_ReadsAnSSDPRequestFromTheSourcePort(t *testing.T) {
	packet := buildUDPPacketWithPayload(t, ssdpUDPPort, 40000, []byte(ssdpMSearch))
	results, _ := NewJA4H().ProcessPacket(packet)
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
}

func TestJA4H_ReadsNoHTTPRequestOverUDPOnAnotherPort(t *testing.T) {
	packet := buildUDPPacketWithPayload(t, 60394, 5353, []byte(ssdpMSearch))
	results, _ := NewJA4H().ProcessPacket(packet)
	if len(results) != 0 {
		t.Errorf("got %d results, want 0", len(results))
	}
	if got := ComputeJA4H(packet); got != "" {
		t.Errorf("ComputeJA4H: got %q, want empty", got)
	}
}

func TestJA4H_ReadsNoValueFromAMalformedDatagramOnTheSSDPPort(t *testing.T) {
	for name, payload := range map[string][]byte{
		"empty":            {},
		"header unended":   []byte("M-SEARCH * HTTP/1.1\r\nHOST: x\r\n"),
		"binary":           {0xff, 0x00, 0x01, 0x02},
		"response":         []byte("HTTP/1.1 200 OK\r\nST: ssdp:all\r\n\r\n"),
		"body not arrived": []byte("POST / HTTP/1.1\r\nContent-Length: 50\r\n\r\nab"),
	} {
		t.Run(name, func(t *testing.T) {
			packet := buildUDPPacketWithPayload(t, 60394, ssdpUDPPort, payload)
			results, _ := NewJA4H().ProcessPacket(packet)
			if len(results) != 0 {
				t.Errorf("got %d results, want 0", len(results))
			}
		})
	}
}
