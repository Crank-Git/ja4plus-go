package ja4plus

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
)

// ssdpMSearch is the request of `latest.pcapng` frame 5. It carries no cookie.
const ssdpMSearch = "M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 1\r\n" +
	"ST: ssdp:all\r\n\r\n"

// buildUDPPacketWithPayload builds one SSDP-addressed UDP packet through the shared builder
// of `ja4l_test.go`, so the tree holds one Ethernet, IPv4 and UDP serialization.
func buildUDPPacketWithPayload(t testing.TB, srcPort, dstPort uint16, payload []byte) gopacket.Packet {
	t.Helper()

	return buildUDPPacketWithIPs(t, net.IP{192, 168, 1, 1}, net.IP{239, 255, 255, 250}, 4, srcPort, dstPort, payload)
}

// #895 reverses ruling #441: the dissector fingerprints an SSDP request, so the library does
// too. The port's issue is Crank-Git/ja4plus#824.
func TestJA4H_ReadsAnSSDPSearchRequestOverUDP(t *testing.T) {
	const want = "ms11nn040000_a3c882e23515_000000000000_000000000000"
	const wantRaw = "ms11nn040000_HOST,MAN,MX,ST__"
	packet := buildUDPPacketWithPayload(t, 60394, ja4hUDPPort, []byte(ssdpMSearch))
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
	if r.SrcPort != 60394 || r.DstPort != ja4hUDPPort {
		t.Errorf("ports: got %d and %d", r.SrcPort, r.DstPort)
	}
	if got := ComputeJA4H(packet); got != want {
		t.Errorf("ComputeJA4H: got %q, want %q", got, want)
	}
}

func TestJA4H_ReadsAnSSDPRequestFromTheSourcePort(t *testing.T) {
	packet := buildUDPPacketWithPayload(t, ja4hUDPPort, 40000, []byte(ssdpMSearch))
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
			packet := buildUDPPacketWithPayload(t, 60394, ja4hUDPPort, payload)
			results, _ := NewJA4H().ProcessPacket(packet)
			if len(results) != 0 {
				t.Errorf("got %d results, want 0", len(results))
			}
		})
	}
}
