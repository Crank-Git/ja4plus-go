package ja4plus

import (
	"bytes"
	"compress/zlib"
	"slices"
	"testing"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
)

// ja4xCompressedCertificateMessage returns one CompressedCertificate handshake message that
// carries the certificates, compressed with the algorithm.
//
// RFC 8879 section 4 states the message, and the compressed bytes hold the body of the
// Certificate message that RFC 8446 section 4.4.2 states, without the handshake header.
func ja4xCompressedCertificateMessage(t *testing.T, algorithm uint16, certs ...[]byte) []byte {
	t.Helper()

	body := tls13TestCertificateMessage(certs...)[4:]

	var compressed bytes.Buffer

	switch algorithm {
	case parser.TLSCertificateCompressionZlib:
		writer := zlib.NewWriter(&compressed)
		_, _ = writer.Write(body)
		_ = writer.Close()
	default:
		t.Fatalf("the test names no writer for algorithm %d", algorithm)
	}

	message := []byte{
		byte(algorithm >> 8), byte(algorithm),
		byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body)),
		byte(compressed.Len() >> 16), byte(compressed.Len() >> 8), byte(compressed.Len()),
	}
	message = append(message, compressed.Bytes()...)

	header := []byte{
		parser.TLSHandshakeCompressedCertificate,
		byte(len(message) >> 16), byte(len(message) >> 8), byte(len(message)),
	}

	return append(header, message...)
}

// ja4xCompressedServer returns a Processor that read the ClientHello of one connection,
// and the server record keys of that connection.
func ja4xCompressedServer(t *testing.T) (*Processor, *parser.TLS13RecordKeys) {
	t.Helper()

	random := bytes.Repeat([]byte{0x3c}, 32)
	secret := bytes.Repeat([]byte{0x58}, 32)

	keys := tls13TestKeys(t, secret)
	keyLog := tls13TestKeyLog(t, parser.TLS13ServerHandshakeSecretLabel, random, secret)
	processor := NewProcessor(WithKeyLog(keyLog))

	client := tls13TestPacket(t,
		tls13TestClientIP, tls13TestServerIP, tls13TestClientPort, tls13TestServerPort,
		1, tls13TestClientHelloRecord(random))
	if _, errs := processor.ProcessPacket(client); len(errs) > 0 {
		t.Fatalf("ProcessPacket returned %v", errs)
	}

	return processor, keys
}

// TestTheProcessorReadsTheCertificateOfAProtectedCompressedCertificate holds the
// acceptance criterion of #889: a protected TLS 1.3 record that carries an RFC 8879
// CompressedCertificate message produces the JA4X value of the certificates inside it.
//
// The FoxIO dissector reads handshake type 25 beside handshake type 11 through
// `IS_CERTIFICATE_HANDSHAKE` at `packet-ja4.c:35`. The maintainer ruled the decoder in on
// 2026-12-01 UTC, and issue #889 is the reversal path. The decoder has no port half, because
// the port decrypts no traffic.
func TestTheProcessorReadsTheCertificateOfAProtectedCompressedCertificate(t *testing.T) {
	leaf := tls13TestCertificate(t, "compressed-leaf.example")
	issuer := tls13TestCertificate(t, "compressed-issuer.example")

	for name, algorithm := range map[string]uint16{
		"zlib": parser.TLSCertificateCompressionZlib,
	} {
		t.Run(name, func(t *testing.T) {
			processor, keys := ja4xCompressedServer(t)

			server := tls13TestProtectRecord(t, keys, ja4xCompressedCertificateMessage(t, algorithm, leaf, issuer),
				parser.TLSRecordTypeHandshake, 0)

			results, errs := processor.ProcessPacket(tls13TestPacket(t,
				tls13TestServerIP, tls13TestClientIP, tls13TestServerPort, tls13TestClientPort,
				1, server))
			if len(errs) > 0 {
				t.Fatalf("ProcessPacket returned %v", errs)
			}

			values := tls13TestFingerprints(results)
			want := []string{ComputeJA4XFromDER(leaf), ComputeJA4XFromDER(issuer)}

			if !slices.Equal(values, want) {
				t.Fatalf("the processor returned %v, and the message carries %v", values, want)
			}
		})
	}
}

// TestTheProcessorReadsNoCertificateOfACompressedCertificateThatMisstatesItsLength holds
// RFC 8879 section 4: a message whose stated length differs from its output produces no
// value, and it never panics.
func TestTheProcessorReadsNoCertificateOfACompressedCertificateThatMisstatesItsLength(t *testing.T) {
	processor, keys := ja4xCompressedServer(t)

	message := ja4xCompressedCertificateMessage(t, parser.TLSCertificateCompressionZlib,
		tls13TestCertificate(t, "liar.example"))
	// The handshake header holds 4 bytes and the algorithm holds 2, so byte 8 is the low
	// byte of the uncompressed length.
	message[8]++

	server := tls13TestProtectRecord(t, keys, message, parser.TLSRecordTypeHandshake, 0)

	results, _ := processor.ProcessPacket(tls13TestPacket(t,
		tls13TestServerIP, tls13TestClientIP, tls13TestServerPort, tls13TestClientPort,
		1, server))

	if values := tls13TestFingerprints(results); len(values) != 0 {
		t.Fatalf("the processor returned %v for a message that states the wrong length", values)
	}
}
