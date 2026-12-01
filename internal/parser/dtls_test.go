package parser

import (
	"slices"
	"testing"

	"github.com/Crank-Git/ja4plus-go/internal/fuzzprop"
)

// dtlsTestHello builds a DTLS ClientHello record with the given cookie.
func dtlsTestHello(recordVersion, helloVersion uint16, cookie []byte) []byte {
	return BuildDTLSRecord(recordVersion, BuildClientHello(helloVersion, []uint16{0xc014, 0x0035}, []TLSExtension{
		MakeSNIExtension("example.com"),
		MakeALPNExtension("h2"),
	}), cookie)
}

// dtlsTestCertificate is a Certificate message with one fragment that holds 3 bytes.
// It carries the 12-byte DTLS handshake header.
var dtlsTestCertificate = []byte{0x0b, 0, 0, 3, 0, 1, 0, 0, 0, 0, 0, 3, 9, 9, 9}

// dtlsTestSetRecordLength writes the length of the first record of a datagram.
func dtlsTestSetRecordLength(payload []byte) {
	length := len(payload) - 13
	payload[11], payload[12] = byte(length>>8), byte(length)
}

func TestParseDTLSClientHelloReadsTheFieldsOfAHelloWithAnEmptyCookie(t *testing.T) {
	hello, err := ParseDTLSClientHello(dtlsTestHello(0xfeff, 0xfeff, nil))
	if err != nil || hello == nil {
		t.Fatalf("ParseDTLSClientHello = %v, %v, want a hello", hello, err)
	}

	if !hello.IsDTLS {
		t.Error("the hello does not carry the DTLS marker")
	}

	if want := []uint16{0xc014, 0x0035}; !slices.Equal(hello.CipherSuites, want) {
		t.Errorf("CipherSuites = %x, want %x", hello.CipherSuites, want)
	}

	if want := []uint16{ExtSNI, ExtALPN}; !slices.Equal(hello.Extensions, want) {
		t.Errorf("Extensions = %x, want %x", hello.Extensions, want)
	}

	if hello.SNI != "example.com" || !slices.Equal(hello.ALPNProtocols, []string{"h2"}) {
		t.Errorf("SNI = %q, ALPN = %q", hello.SNI, hello.ALPNProtocols)
	}
}

// The second ClientHello of a handshake repeats the cookie of a HelloVerifyRequest. The
// cookie sits between the session identifier and the cipher suites, so a reader that skips
// it reads the same cipher suites as the first hello.
func TestParseDTLSClientHelloSkipsTheCookie(t *testing.T) {
	cookie := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	hello, err := ParseDTLSClientHello(dtlsTestHello(0xfeff, 0xfefd, cookie))
	if err != nil || hello == nil {
		t.Fatalf("ParseDTLSClientHello = %v, %v, want a hello", hello, err)
	}

	if want := []uint16{0xc014, 0x0035}; !slices.Equal(hello.CipherSuites, want) {
		t.Errorf("CipherSuites = %x, want %x", hello.CipherSuites, want)
	}
}

// `technical_details/JA4.md:58` states the version rule.
// The maintainer ruled on 2026-12-01 UTC, in #903 (Crank-Git/ja4plus#828 holds the port half), that this library reads it, and never the
// record version that the dissector reads. A DTLS 1.2 client can open with a DTLS 1.0
// record version, and the two fields then differ.
func TestParseDTLSClientHelloReadsTheHelloVersion(t *testing.T) {
	hello, err := ParseDTLSClientHello(dtlsTestHello(0xfeff, 0xfefd, nil))
	if err != nil || hello == nil {
		t.Fatalf("ParseDTLSClientHello = %v, %v, want a hello", hello, err)
	}

	if hello.Version != 0xfefd {
		t.Errorf("Version = %#x, want the hello version 0xfefd", hello.Version)
	}
}

func TestParseDTLSClientHelloFindsTheHelloBehindAnotherRecord(t *testing.T) {
	// An alert record with 2 bytes of content sits in front of the handshake record.
	alert := []byte{21, 0xfe, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0}
	payload := append(alert, dtlsTestHello(0xfeff, 0xfeff, nil)...)

	hello, err := ParseDTLSClientHello(payload)
	if err != nil || hello == nil {
		t.Fatalf("ParseDTLSClientHello = %v, %v, want a hello", hello, err)
	}
}

func TestParseDTLSClientHelloReadsNothingFromATLSRecord(t *testing.T) {
	hello, err := ParseDTLSClientHello(BuildClientHello(0x0303, []uint16{0x1301}, nil))
	if hello != nil || err != nil {
		t.Errorf("ParseDTLSClientHello = %v, %v, want nil, nil", hello, err)
	}
}

func TestParseDTLSClientHelloReadsNothingFromAServerHello(t *testing.T) {
	payload := BuildDTLSRecord(0xfeff, BuildServerHello(0xfeff, 0x0035, nil), nil)

	hello, err := ParseDTLSClientHello(payload)
	if hello != nil || err != nil {
		t.Errorf("ParseDTLSClientHello = %v, %v, want nil, nil", hello, err)
	}
}

// A hello split over two datagrams carries a fragment_length below its length. The library
// keeps no fragment table for DTLS, so it reads no value from either piece.
func TestParseDTLSClientHelloReadsNothingFromAFragment(t *testing.T) {
	payload := dtlsTestHello(0xfeff, 0xfeff, nil)

	// The fragment_length field of the handshake header ends at offset 13+11.
	payload[13+11] -= 4

	hello, err := ParseDTLSClientHello(payload)
	if hello != nil || err != nil {
		t.Errorf("ParseDTLSClientHello = %v, %v, want nil, nil", hello, err)
	}
}

func TestParseDTLSClientHelloRejectsATruncatedRecord(t *testing.T) {
	payload := dtlsTestHello(0xfeff, 0xfeff, nil)

	if _, err := ParseDTLSClientHello(payload[:len(payload)-3]); err == nil {
		t.Error("ParseDTLSClientHello accepts a record that the datagram cuts short")
	}
}

func TestParseDTLSClientHelloRejectsACookieThatPassesTheMessage(t *testing.T) {
	payload := dtlsTestHello(0xfeff, 0xfeff, nil)

	// The cookie length byte follows the 13-byte record header, the 12-byte handshake
	// header, the version, the random and the empty session identifier.
	payload[13+12+2+32+1] = 0xff

	if _, err := ParseDTLSClientHello(payload); err == nil {
		t.Error("ParseDTLSClientHello accepts a cookie length that passes the message")
	}
}

func TestParseDTLSServerHelloReadsTheFieldsOfTheHello(t *testing.T) {
	payload := BuildDTLSRecord(0xfefd, BuildServerHello(0xfefd, 0x002f, []TLSExtension{
		MakeALPNExtension("h2"),
	}), nil)

	hello, err := ParseDTLSServerHello(payload)
	if err != nil || hello == nil {
		t.Fatalf("ParseDTLSServerHello = %v, %v, want a hello", hello, err)
	}

	if !hello.IsDTLS || hello.Version != 0xfefd || hello.CipherSuite != 0x002f || hello.ALPNProtocol != "h2" {
		t.Errorf("ParseDTLSServerHello = %+v", hello)
	}
}

// DTLS puts the ServerHello and the Certificate in one datagram. The second message must
// not move the reading.
func TestParseDTLSServerHelloReadsTheHelloBeforeACertificateMessage(t *testing.T) {
	payload := append(BuildDTLSRecord(0xfeff, BuildServerHello(0xfeff, 0x0035, nil), nil), dtlsTestCertificate...)
	dtlsTestSetRecordLength(payload)

	hello, err := ParseDTLSServerHello(payload)
	if err != nil || hello == nil || hello.CipherSuite != 0x0035 {
		t.Fatalf("ParseDTLSServerHello = %+v, %v", hello, err)
	}
}

func TestParseDTLSServerHelloFindsTheHelloAfterACertificateMessage(t *testing.T) {
	hello := BuildDTLSRecord(0xfeff, BuildServerHello(0xfeff, 0x0035, nil), nil)

	payload := append(hello[:13:13], dtlsTestCertificate...)
	payload = append(payload, hello[13:]...)
	dtlsTestSetRecordLength(payload)

	got, err := ParseDTLSServerHello(payload)
	if err != nil || got == nil || got.CipherSuite != 0x0035 {
		t.Fatalf("ParseDTLSServerHello = %+v, %v", got, err)
	}
}

func TestParseDTLSServerHelloReadsNothingFromAClientHello(t *testing.T) {
	hello, err := ParseDTLSServerHello(dtlsTestHello(0xfeff, 0xfeff, nil))
	if hello != nil || err != nil {
		t.Errorf("ParseDTLSServerHello = %v, %v, want nil, nil", hello, err)
	}
}

// A ServerHello without supported_versions reads the hello version, and never the record
// version. #903 holds the ruling, and Crank-Git/ja4plus#828 holds the port half.
func TestParseDTLSServerHelloReadsTheHelloVersion(t *testing.T) {
	payload := BuildDTLSRecord(0xfeff, BuildServerHello(0xfefd, 0x1301, nil), nil)

	hello, err := ParseDTLSServerHello(payload)
	if err != nil || hello == nil {
		t.Fatalf("ParseDTLSServerHello = %v, %v", hello, err)
	}

	if hello.Version != 0xfefd {
		t.Errorf("Version = %#x, want 0xfefd", hello.Version)
	}
}

// FuzzParseDTLSClientHelloReadsAnyPayload proves that ParseDTLSClientHello returns for any
// UDP payload. The seeds hold a well-formed hello with a cookie, an empty payload and a
// record header without a body.
func FuzzParseDTLSClientHelloReadsAnyPayload(f *testing.F) {
	f.Add(dtlsTestHello(0xfeff, 0xfeff, []byte{1, 2, 3, 4}))
	f.Add([]byte{})
	f.Add([]byte{0x16, 0xfe, 0xff})

	f.Fuzz(func(t *testing.T, payload []byte) {
		input := fuzzprop.ExactInput(payload)

		fuzzprop.Check(t, len(input), func() any {
			hello, err := ParseDTLSClientHello(input)

			return []any{hello, err}
		})
	})
}

// FuzzParseDTLSServerHelloReadsAnyPayload proves that ParseDTLSServerHello returns for any
// UDP payload.
func FuzzParseDTLSServerHelloReadsAnyPayload(f *testing.F) {
	f.Add(BuildDTLSRecord(0xfeff, BuildServerHello(0xfeff, 0x0035, nil), nil))
	f.Add([]byte{})
	f.Add([]byte{0x16, 0xfe, 0xff})

	f.Fuzz(func(t *testing.T, payload []byte) {
		input := fuzzprop.ExactInput(payload)

		fuzzprop.Check(t, len(input), func() any {
			hello, err := ParseDTLSServerHello(input)

			return []any{hello, err}
		})
	})
}
