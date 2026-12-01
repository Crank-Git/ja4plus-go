package ja4plus

import (
	"net"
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

	return buildUDPPacketWithIPs(t, net.IP{10, 0, 0, 1}, net.IP{10, 0, 0, 2}, 64,
		uint16(srcPort), uint16(dstPort), payload)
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

	// The part reads: protocol d, version d2 of the hello, name d, although the record says 1.0, 2 ciphers, 2 extensions, h2.
	if !strings.HasPrefix(results[0].Fingerprint, "dd2d0202h2_") {
		t.Errorf("Fingerprint = %q, want the prefix dd2d0202h2_", results[0].Fingerprint)
	}

	if results[0].DstPort != 4433 {
		t.Errorf("DstPort = %d, want 4433", results[0].DstPort)
	}
}

// #903, with Crank-Git/ja4plus#828 for the port half: a ServerHello of version 0xfefd inside a record of version 0xfeff writes d2 digits.
func TestJA4SReadsTheHelloVersionOfADTLSServerHello(t *testing.T) {
	hello := parser.BuildServerHello(0xfefd, 0x002f, nil)
	payload := parser.BuildDTLSRecord(0xfeff, hello, nil)

	results, err := NewJA4S().ProcessPacket(dtlsDatagram(t, payload, 4433, 40000))
	if err != nil || len(results) != 1 {
		t.Fatalf("ProcessPacket = %v, %v, want one result", results, err)
	}

	if !strings.HasPrefix(results[0].Fingerprint, "dd200") {
		t.Errorf("Fingerprint = %q, want the prefix dd200", results[0].Fingerprint)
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

// `technical_details/JA4.md:58` states: "If extension 0x002b exists
// (supported_versions), then the version is the highest value in the extension. Remember to
// ignore GREASE values." The hello version plays no part. `wireshark/source/packet-ja4.c:31`
// and `zeek/scripts/fingerprints/ja4/helpers.zeek:106` each compare the values as numbers,
// so the inverted DTLS wire values keep that order. This is a reading of rank 1 text under
// the order of authority of #874. The ruling of #903 covers a hello without the extension,
// and Crank-Git/ja4plus#828 holds the port half.
func TestJA4ReadsTheHighestExtensionValueAndNeverTheHelloVersion(t *testing.T) {
	cases := []struct {
		name  string
		hello *parser.ClientHello
		want  string
	}{
		{"an extension of 0xfefc alone beats a 0xfefd hello", &parser.ClientHello{IsDTLS: true, Version: 0xfefd, SupportedVersions: []uint16{0xfefc}}, "dd3"},
		{"the larger number of two values wins", &parser.ClientHello{IsDTLS: true, Version: 0xfeff, SupportedVersions: []uint16{0xfefc, 0xfefd}}, "dd2"},
		{"a GREASE value is ignored", &parser.ClientHello{IsDTLS: true, Version: 0xfeff, SupportedVersions: []uint16{0x0a0a, 0xfefc}}, "dd3"},
		{"TLS ignores the hello version too", &parser.ClientHello{Version: 0x0303, SupportedVersions: []uint16{0x0302}}, "t11"},
		{"a hello without the extension reads its own version", &parser.ClientHello{IsDTLS: true, Version: 0xfefd}, "dd2"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ja4PartA(c.hello); !strings.HasPrefix(got, c.want) {
				t.Errorf("part a = %q, want the prefix %s", got, c.want)
			}
		})
	}
}

func TestJA4SReadsTheExtensionValueOfADTLSServerHello(t *testing.T) {
	hello := parser.BuildServerHello(0xfefd, 0x002f, []parser.TLSExtension{parser.MakeSupportedVersionsServerExtension(0xfefc)})
	payload := parser.BuildDTLSRecord(0xfeff, hello, nil)

	results, err := NewJA4S().ProcessPacket(dtlsDatagram(t, payload, 4433, 40000))
	if err != nil || len(results) != 1 {
		t.Fatalf("ProcessPacket = %v, %v, want one result", results, err)
	}

	if !strings.HasPrefix(results[0].Fingerprint, "dd3") {
		t.Errorf("Fingerprint = %q, want the prefix dd3", results[0].Fingerprint)
	}
}
