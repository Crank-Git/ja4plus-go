package ja4plus

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	ja4xQUICClientIP   = "10.0.0.1"
	ja4xQUICServerIP   = "10.0.0.2"
	ja4xQUICClientPort = 50280
	ja4xQUICServerPort = 443
)

// ja4xQUICHandshakePacket returns one protected QUIC version 1 Handshake packet that carries
// the frames. RFC 9001 section 5.1 states the key derivation, and section 5.4 states the
// header protection this function applies. The packet number is zero.
func ja4xQUICHandshakePacket(t *testing.T, secret, frames []byte) []byte {
	t.Helper()

	key, iv, hpKey, err := parser.DeriveQUICKeys(secret)
	if err != nil {
		t.Fatalf("DeriveQUICKeys returned %v", err)
	}

	scid := bytes.Repeat([]byte{0x77}, 8)

	// 0xe0 names a long header, the fixed bit, the Handshake type and a packet number of one
	// byte.
	header := []byte{0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, byte(len(scid))}
	header = append(header, scid...)

	length := 1 + len(frames) + 16
	header = append(header, 0x40|byte(length>>8), byte(length))

	packetNumberOffset := len(header)
	header = append(header, 0x00)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher returned %v", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM returned %v", err)
	}

	packet := aead.Seal(header, iv, frames, header)

	protection, err := aes.NewCipher(hpKey)
	if err != nil {
		t.Fatalf("aes.NewCipher returned %v", err)
	}

	mask := make([]byte, aes.BlockSize)
	protection.Encrypt(mask, packet[packetNumberOffset+4:packetNumberOffset+4+aes.BlockSize])

	packet[0] ^= mask[0] & 0x0f
	packet[packetNumberOffset] ^= mask[1]

	return packet
}

// ja4xQUICCryptoFrame returns one CRYPTO frame of RFC 9000 section 19.6.
func ja4xQUICCryptoFrame(offset int, data []byte) []byte {
	frame := []byte{0x06}
	frame = appendQUICVarint(frame, uint64(offset))
	frame = appendQUICVarint(frame, uint64(len(data)))

	return append(frame, data...)
}

// ja4xQUICDatagram returns one UDP packet that carries the payload.
func ja4xQUICDatagram(t *testing.T, srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) gopacket.Packet {
	t.Helper()

	ip := &layers.IPv4{
		SrcIP:    net.ParseIP(srcIP),
		DstIP:    net.ParseIP(dstIP),
		Protocol: layers.IPProtocolUDP,
		Version:  4,
		TTL:      64,
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	_ = udp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}

	if err := gopacket.SerializeLayers(buf, opts, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("SerializeLayers returned %v", err)
	}

	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	packet.Metadata().Timestamp = time.Now()

	return packet
}

// ja4xQUICClient returns a Processor that read the client Initial packet of one connection.
func ja4xQUICClient(t *testing.T, secret []byte) *Processor {
	t.Helper()

	random := bytes.Repeat([]byte{0x6a}, 32)
	keyLog := tls13TestKeyLog(t, parser.TLS13ServerHandshakeSecretLabel, random, secret)
	processor := NewProcessor(WithKeyLog(keyLog))

	// The ClientHello record holds the handshake message after its 5-byte record header.
	hello := tls13TestClientHelloRecord(random)[5:]
	initial := buildQUICClientInitial(t, []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}, []byte{0x01}, hello)

	_, errs := processor.ProcessPacket(ja4xQUICDatagram(t,
		ja4xQUICClientIP, ja4xQUICServerIP, ja4xQUICClientPort, ja4xQUICServerPort, initial))
	if len(errs) > 0 {
		t.Fatalf("ProcessPacket returned %v", errs)
	}

	return processor
}

func ja4xQUICServerPacket(t *testing.T, packet []byte) gopacket.Packet {
	t.Helper()

	return ja4xQUICDatagram(t, ja4xQUICServerIP, ja4xQUICClientIP, ja4xQUICServerPort, ja4xQUICClientPort, packet)
}

// TestTheProcessorReadsTheCertificateOfAQUICHandshakeThatSpansTwoPackets holds the QUIC half
// of #889: the server sends the Certificate message in CRYPTO frames of two Handshake
// packets, and the second packet completes it. The decoder has no port half, because the
// port decrypts no traffic.
//
// The FoxIO dissector reads frame 51 of `chrome-cloudflare-quic-with-secrets.pcapng` the same
// way, and the conformance suite holds that capture.
func TestTheProcessorReadsTheCertificateOfAQUICHandshakeThatSpansTwoPackets(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	leaf := tls13TestCertificate(t, "quic-leaf.example")
	issuer := tls13TestCertificate(t, "quic-issuer.example")

	for name, message := range map[string][]byte{
		"plain":      tls13TestCertificateMessage(leaf, issuer),
		"compressed": ja4xCompressedCertificateMessage(t, parser.TLSCertificateCompressionZlib, leaf, issuer),
	} {
		t.Run(name, func(t *testing.T) {
			processor := ja4xQUICClient(t, secret)

			half := len(message) / 2
			first := ja4xQUICHandshakePacket(t, secret, ja4xQUICCryptoFrame(0, message[:half]))
			second := ja4xQUICHandshakePacket(t, secret, ja4xQUICCryptoFrame(half, message[half:]))

			results, errs := processor.ProcessPacket(ja4xQUICServerPacket(t, first))
			if len(errs) > 0 || len(tls13TestFingerprints(results)) != 0 {
				t.Fatalf("the first packet returned %v and %v, and it completes no message", results, errs)
			}

			results, errs = processor.ProcessPacket(ja4xQUICServerPacket(t, second))
			if len(errs) > 0 {
				t.Fatalf("ProcessPacket returned %v", errs)
			}

			want := []string{ComputeJA4XFromDER(leaf), ComputeJA4XFromDER(issuer)}
			if got := tls13TestFingerprints(results); !slices.Equal(got, want) {
				t.Fatalf("the second packet returned %v, and the message carries %v", got, want)
			}

			// A later Handshake packet repeats no value.
			results, _ = processor.ProcessPacket(ja4xQUICServerPacket(t, second))
			if got := tls13TestFingerprints(results); len(got) != 0 {
				t.Fatalf("a repeated packet returned %v", got)
			}
		})
	}
}

func TestTheProcessorReadsNoQUICCertificateWithoutTheClientInitialPacket(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	leaf := tls13TestCertificate(t, "quic-leaf.example")

	keyLog := tls13TestKeyLog(t, parser.TLS13ServerHandshakeSecretLabel, bytes.Repeat([]byte{0x6a}, 32), secret)
	processor := NewProcessor(WithKeyLog(keyLog))

	packet := ja4xQUICHandshakePacket(t, secret, ja4xQUICCryptoFrame(0, tls13TestCertificateMessage(leaf)))

	results, _ := processor.ProcessPacket(ja4xQUICServerPacket(t, packet))
	if got := tls13TestFingerprints(results); len(got) != 0 {
		t.Fatalf("the processor returned %v for a connection with no client Initial packet", got)
	}
}

func TestTheProcessorReadsNoQUICCertificateWithoutAKeyLog(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	leaf := tls13TestCertificate(t, "quic-leaf.example")

	processor := NewProcessor()

	hello := tls13TestClientHelloRecord(bytes.Repeat([]byte{0x6a}, 32))[5:]
	initial := buildQUICClientInitial(t, []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}, []byte{0x01}, hello)

	_, _ = processor.ProcessPacket(ja4xQUICDatagram(t,
		ja4xQUICClientIP, ja4xQUICServerIP, ja4xQUICClientPort, ja4xQUICServerPort, initial))

	packet := ja4xQUICHandshakePacket(t, secret, ja4xQUICCryptoFrame(0, tls13TestCertificateMessage(leaf)))

	results, _ := processor.ProcessPacket(ja4xQUICServerPacket(t, packet))
	if got := tls13TestFingerprints(results); len(got) != 0 {
		t.Fatalf("the processor returned %v without a key log", got)
	}
}

// TestJA4XCleanupConnectionRemovesTheQUICConnection holds the removal path that
// `.claude/rules/concurrency.md` requires for a new state map.
func TestJA4XCleanupConnectionRemovesTheQUICConnection(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	processor := ja4xQUICClient(t, secret)

	if len(processor.ja4x.quicConnections) != 1 {
		t.Fatalf("the reader holds %d QUIC connections, and one client Initial packet arrived",
			len(processor.ja4x.quicConnections))
	}

	processor.ja4x.CleanupConnection(ja4xQUICClientIP, ja4xQUICClientPort, ja4xQUICServerIP, ja4xQUICServerPort, "udp")

	if len(processor.ja4x.quicConnections) != 0 {
		t.Fatalf("CleanupConnection left %d QUIC connections", len(processor.ja4x.quicConnections))
	}

	processor.ja4x.Reset()

	if len(processor.ja4x.quicConnections) != 0 {
		t.Fatalf("Reset left %d QUIC connections", len(processor.ja4x.quicConnections))
	}
}

func TestJA4XBoundsTheQUICConnectionTable(t *testing.T) {
	secret := bytes.Repeat([]byte{0x42}, 32)
	processor := ja4xQUICClient(t, secret)

	hello := tls13TestClientHelloRecord(bytes.Repeat([]byte{0x6a}, 32))[5:]
	initial := buildQUICClientInitial(t, []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}, []byte{0x01}, hello)

	for port := range 4 * ja4xMaxStreams {
		_, _ = processor.ProcessPacket(ja4xQUICDatagram(t,
			ja4xQUICClientIP, ja4xQUICServerIP, uint16(20000+port), ja4xQUICServerPort, initial))

		if got := len(processor.ja4x.quicConnections); got > ja4xMaxStreams {
			t.Fatalf("the reader holds %d QUIC connections, and the bound is %d", got, ja4xMaxStreams)
		}
	}
}
