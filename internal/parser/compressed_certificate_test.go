package parser

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// compressedCertificateTestBody returns the body of one CompressedCertificate message.
// RFC 8879 section 4 states the layout: a two-byte algorithm, a three-byte uncompressed
// length, a three-byte length of the compressed bytes, and the compressed bytes.
func compressedCertificateTestBody(algorithm uint16, uncompressedLength int, compressed []byte) []byte {
	body := []byte{
		byte(algorithm >> 8), byte(algorithm),
		byte(uncompressedLength >> 16), byte(uncompressedLength >> 8), byte(uncompressedLength),
		byte(len(compressed) >> 16), byte(len(compressed) >> 8), byte(len(compressed)),
	}

	return append(body, compressed...)
}

// compressedCertificateTestCompress compresses the message with the named algorithm.
func compressedCertificateTestCompress(t *testing.T, algorithm uint16, message []byte) []byte {
	t.Helper()

	var out bytes.Buffer

	switch algorithm {
	case TLSCertificateCompressionZlib:
		writer := zlib.NewWriter(&out)
		if _, err := writer.Write(message); err != nil {
			t.Fatalf("zlib write returned %v", err)
		}

		if err := writer.Close(); err != nil {
			t.Fatalf("zlib close returned %v", err)
		}
	case TLSCertificateCompressionBrotli:
		// The module of the decoder holds no writer, so the test holds the two streams that
		// `github.com/andybalholm/brotli` v1.3.0 wrote for them, as hexadecimal.
		switch {
		case bytes.Equal(message, compressedCertificateTestMessage()):
			out.Write(compressedCertificateTestHex(t, brotliMessageHex))
		case len(message) == brotliBombLength:
			out.Write(compressedCertificateTestHex(t, brotliBombHex))
		default:
			t.Fatalf("the test holds no brotli stream for a message of %d bytes", len(message))
		}
	case TLSCertificateCompressionZstd:
		writer, err := zstd.NewWriter(&out)
		if err != nil {
			t.Fatalf("zstd.NewWriter returned %v", err)
		}

		if _, err := writer.Write(message); err != nil {
			t.Fatalf("zstd write returned %v", err)
		}

		if err := writer.Close(); err != nil {
			t.Fatalf("zstd close returned %v", err)
		}
	default:
		t.Fatalf("the test names no writer for algorithm %d", algorithm)
	}

	return out.Bytes()
}

// brotliMessageHex is the brotli stream of compressedCertificateTestMessage, and
// brotliBombHex is the brotli stream of brotliBombLength zero bytes.
const (
	brotliMessageHex = "1b5f0400e493614cb6f35b3485a28069b02ace82fb87d9be072416358f2c07"
	brotliBombHex    = "cbffff3f002400e2b14072effff8ffff078004401c1680eefd1fffffff00900088c302d0bdffe3ffff1f001200715800baf77f03"
	brotliBombLength = 32 << 20
)

func compressedCertificateTestHex(t *testing.T, value string) []byte {
	t.Helper()

	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("hex.DecodeString returned %v", err)
	}

	return decoded
}

// compressedCertificateTestMessage returns a message that compresses well, so the
// compressed form differs from the message.
func compressedCertificateTestMessage() []byte {
	return bytes.Repeat([]byte("certificate-chain-0123456789"), 40)
}

func TestDecompressCertificateReturnsTheMessageForEachAlgorithm(t *testing.T) {
	message := compressedCertificateTestMessage()

	for name, algorithm := range map[string]uint16{
		"zlib":   TLSCertificateCompressionZlib,
		"brotli": TLSCertificateCompressionBrotli,
		"zstd":   TLSCertificateCompressionZstd,
	} {
		t.Run(name, func(t *testing.T) {
			compressed := compressedCertificateTestCompress(t, algorithm, message)
			body := compressedCertificateTestBody(algorithm, len(message), compressed)

			got, err := DecompressCertificate(body)
			if err != nil {
				t.Fatalf("DecompressCertificate returned %v", err)
			}

			if !bytes.Equal(got, message) {
				t.Fatalf("DecompressCertificate returned %d bytes, and the message holds %d", len(got), len(message))
			}
		})
	}
}

func TestDecompressCertificateRejectsAnUnknownAlgorithm(t *testing.T) {
	body := compressedCertificateTestBody(0x0007, 4, []byte{1, 2, 3, 4})

	if _, err := DecompressCertificate(body); err == nil {
		t.Fatal("DecompressCertificate accepted algorithm 7, and RFC 8879 names three")
	}
}

func TestDecompressCertificateRejectsAnUncompressedLengthThatDiffersFromTheOutput(t *testing.T) {
	message := compressedCertificateTestMessage()
	compressed := compressedCertificateTestCompress(t, TLSCertificateCompressionZlib, message)

	for name, claimed := range map[string]int{
		"shorter": len(message) - 1,
		"longer":  len(message) + 1,
	} {
		t.Run(name, func(t *testing.T) {
			body := compressedCertificateTestBody(TLSCertificateCompressionZlib, claimed, compressed)

			if _, err := DecompressCertificate(body); err == nil {
				t.Fatalf("DecompressCertificate accepted a length of %d for an output of %d", claimed, len(message))
			}
		})
	}
}

func TestDecompressCertificateRejectsAnUncompressedLengthPastTheBound(t *testing.T) {
	compressed := compressedCertificateTestCompress(t, TLSCertificateCompressionZlib, []byte("x"))
	body := compressedCertificateTestBody(TLSCertificateCompressionZlib, MaxUncompressedCertificateBytes+1, compressed)

	if _, err := DecompressCertificate(body); err == nil {
		t.Fatal("DecompressCertificate accepted a length above MaxUncompressedCertificateBytes")
	}
}

func TestDecompressCertificateStopsADecompressionBomb(t *testing.T) {
	// 32 MiB of zero bytes compress to a few kilobytes, and the message claims 16 bytes.
	// The reader must stop at the claimed length and never hold the whole output.
	bomb := make([]byte, brotliBombLength)

	for name, algorithm := range map[string]uint16{
		"zlib":   TLSCertificateCompressionZlib,
		"brotli": TLSCertificateCompressionBrotli,
		"zstd":   TLSCertificateCompressionZstd,
	} {
		t.Run(name, func(t *testing.T) {
			compressed := compressedCertificateTestCompress(t, algorithm, bomb)
			body := compressedCertificateTestBody(algorithm, 16, compressed)

			if _, err := DecompressCertificate(body); err == nil {
				t.Fatal("DecompressCertificate accepted an output past the claimed length")
			}
		})
	}
}

func TestDecompressCertificateRejectsATruncatedBody(t *testing.T) {
	message := compressedCertificateTestMessage()
	compressed := compressedCertificateTestCompress(t, TLSCertificateCompressionBrotli, message)
	body := compressedCertificateTestBody(TLSCertificateCompressionBrotli, len(message), compressed)

	for _, length := range []int{0, 4, 7, 8, len(body) - 1} {
		if _, err := DecompressCertificate(body[:length]); err == nil {
			t.Errorf("DecompressCertificate accepted a body cut to %d bytes", length)
		}
	}
}

func TestDecompressCertificateRejectsCompressedBytesThatAreNotAStream(t *testing.T) {
	for _, algorithm := range []uint16{
		TLSCertificateCompressionZlib, TLSCertificateCompressionBrotli, TLSCertificateCompressionZstd,
	} {
		body := compressedCertificateTestBody(algorithm, 32, bytes.Repeat([]byte{0xff}, 32))

		if _, err := DecompressCertificate(body); err == nil {
			t.Errorf("DecompressCertificate accepted garbage under algorithm %d", algorithm)
		}
	}
}

// The decompressor has no port half under #889, because the port decrypts no traffic.
func FuzzDecompressCertificate(f *testing.F) {
	message := compressedCertificateTestMessage()

	var out bytes.Buffer

	writer := zlib.NewWriter(&out)
	_, _ = writer.Write(message)
	_ = writer.Close()

	f.Add(compressedCertificateTestBody(TLSCertificateCompressionZlib, len(message), out.Bytes()))
	f.Add(compressedCertificateTestBody(TLSCertificateCompressionBrotli, MaxUncompressedCertificateBytes, []byte{0x8b, 0x00}))
	f.Add(compressedCertificateTestBody(TLSCertificateCompressionZstd, MaxUncompressedCertificateBytes, []byte{0x28, 0xb5, 0x2f, 0xfd}))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := DecompressCertificate(body)
		if err == nil && len(got) > MaxUncompressedCertificateBytes {
			t.Fatalf("DecompressCertificate returned %d bytes, past the bound", len(got))
		}
	})
}
