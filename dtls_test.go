package ja4plus

import (
	"strings"
	"testing"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// The maintainer ruled on 2026-12-01 UTC, in #897, that JA4 and JA4S read a DTLS handshake
// and write the protocol character `d`. `technical_details/JA4.md:54` and
// `wireshark/source/packet-ja4.c:754` state the character. The Zeek baseline of
// `tests.ja4-dtls` writes `t`, and this library declines that character. The ruling binds
// the port too, and `Crank-Git/ja4plus#828` holds that half.

// dtlsDatagram wraps a UDP payload in an Ethernet, IPv4 and UDP packet.
func dtlsDatagram(t *testing.T, payload []byte, srcPort, dstPort layers.UDPPort) gopacket.Packet {
	t.Helper()

	ip := &layers.IPv4{
		Version:  4,
		IHL:      5,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    []byte{10, 0, 0, 1},
		DstIP:    []byte{10, 0, 0, 2},
	}
	udp := &layers.UDP{SrcPort: srcPort, DstPort: dstPort}

	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("the test does not set the network layer: %v", err)
	}

	buffer := gopacket.NewSerializeBuffer()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	if err := gopacket.SerializeLayers(buffer, options,
		&layers.Ethernet{SrcMAC: []byte{1, 1, 1, 1, 1, 1}, DstMAC: []byte{2, 2, 2, 2, 2, 2},
			EthernetType: layers.EthernetTypeIPv4},
		ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("the test does not serialize the packet: %v", err)
	}

	return gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestJA4WritesTheProtocolCharacterDForADTLSClientHello(t *testing.T) {
	hello := parser.BuildClientHello(0xfefd, []uint16{0xc014, 0x0035}, []parser.TLSExtension{
		parser.MakeSNIExtension("example.com"),
		parser.MakeALPNExtension("h2"),
	})
	payload := parser.BuildDTLSRecord(0xfeff, hello, []byte{1, 2, 3, 4})

	results, err := NewJA4().ProcessPacket(dtlsDatagram(t, payload, 40000, 4433))
	if err != nil || len(results) != 1 {
		t.Fatalf("ProcessPacket = %v, %v, want one result", results, err)
	}

	// The part reads: protocol d, version d1 of the record, name d, 2 ciphers, 2 extensions, h2.
	if !strings.HasPrefix(results[0].Fingerprint, "dd1d0202h2_") {
		t.Errorf("Fingerprint = %q, want the prefix dd1d0202h2_", results[0].Fingerprint)
	}

	if results[0].DstPort != 4433 {
		t.Errorf("DstPort = %d, want 4433", results[0].DstPort)
	}
}

func TestJA4SWritesTheProtocolCharacterDForADTLSServerHello(t *testing.T) {
	hello := parser.BuildServerHello(0xfefd, 0x002f, []parser.TLSExtension{parser.MakeALPNExtension("h2")})
	payload := parser.BuildDTLSRecord(0xfefd, hello, nil)

	results, err := NewJA4S().ProcessPacket(dtlsDatagram(t, payload, 4433, 40000))
	if err != nil || len(results) != 1 {
		t.Fatalf("ProcessPacket = %v, %v, want one result", results, err)
	}

	// The part reads: protocol d, version d2, 1 extension, h2. The cipher is 002f.
	if !strings.HasPrefix(results[0].Fingerprint, "dd201h2_002f_") {
		t.Errorf("Fingerprint = %q, want the prefix dd201h2_002f_", results[0].Fingerprint)
	}
}

func TestJA4ReturnsAnErrorForADTLSClientHelloThatTheDatagramCutsShort(t *testing.T) {
	hello := parser.BuildClientHello(0xfeff, []uint16{0x0035}, nil)
	payload := parser.BuildDTLSRecord(0xfeff, hello, nil)

	if _, err := NewJA4().ProcessPacket(dtlsDatagram(t, payload[:len(payload)-2], 40000, 4433)); err == nil {
		t.Error("ProcessPacket accepts a DTLS record that the datagram cuts short")
	}
}

// The dissector takes the larger of the record version and each supported_versions value as
// numbers. A DTLS 1.0 record version of 0xfeff therefore outranks the value 0xfefc, and a
// reader that prefers the extension alone writes d3.
// `wireshark/source/packet-ja4.c:1042` holds the maximum.
func TestJA4TakesTheLargerOfTheRecordVersionAndTheExtensionForDTLS(t *testing.T) {
	hello := &parser.ClientHello{IsDTLS: true, Version: 0xfeff, SupportedVersions: []uint16{0xfefc}}

	if got := ja4PartA(hello); !strings.HasPrefix(got, "dd1") {
		t.Errorf("part a = %q, want the prefix dd1", got)
	}

	tlsHello := &parser.ClientHello{Version: 0x0303, SupportedVersions: []uint16{0x0302}}

	if got := ja4PartA(tlsHello); !strings.HasPrefix(got, "t11") {
		t.Errorf("part a = %q, want the prefix t11, because TLS reads the extension alone", got)
	}
}
