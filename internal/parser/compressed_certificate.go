package parser

import (
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"

	"github.com/dsnet/compress/brotli"
	"github.com/klauspost/compress/zstd"
)

// TLSHandshakeCompressedCertificate is the handshake type of a CompressedCertificate
// message.
//
// RFC 8879 section 4 states it as `compressed_certificate(25)`, and the FoxIO dissector
// reads it through `IS_CERTIFICATE_HANDSHAKE` at `packet-ja4.c:35`.
const TLSHandshakeCompressedCertificate = 0x19

// The values of `CertificateCompressionAlgorithm`, which RFC 8879 section 4 states.
//
// The dissector at `epan/dissectors/packet-tls-utils.c` of Wireshark v4.6.0 decompresses
// these three and no other value.
const (
	TLSCertificateCompressionZlib   = 1
	TLSCertificateCompressionBrotli = 2
	TLSCertificateCompressionZstd   = 3
)

// MaxUncompressedCertificateBytes bounds the uncompressed length that DecompressCertificate
// accepts.
//
// RFC 8879 section 5 states that TLS framing limits a certificate message to 16777216
// bytes. This library bounds the message at 1 MiB, the same value as the stream bound of
// `JA4XFingerprinter`, because a certificate chain beyond that bound fits in no stream the
// reader keeps. The bound holds before any allocation, so a crafted length costs no memory.
const MaxUncompressedCertificateBytes = 1 << 20

// compressedCertificateHeaderLength is the byte count of the algorithm, the uncompressed
// length and the length of the compressed bytes.
const compressedCertificateHeaderLength = 2 + 3 + 3

// zstdMaxWindowBytes bounds the window that a zstd stream asks the decoder to hold.
//
// RFC 8878 section 3.1.1.1.2 states 8 MB as the window every decoder must support, and the
// bound of this file equals it. A stream that asks for more is not a certificate. A lower
// bound near the 1 MiB output would reject a compliant peer that declares a wide window for
// a small message, and the decoder holds the window for one call only.
const zstdMaxWindowBytes = 8 << 20

// DecompressCertificate returns the Certificate message that the body of one
// CompressedCertificate message holds.
//
// body starts after the 4-byte handshake header. The result starts at the
// `certificate_request_context` field, as the body of a Certificate message does, and it
// holds no handshake header. RFC 8879 section 4 states the layout:
//
//	struct {
//	    CertificateCompressionAlgorithm algorithm;
//	    uint24 uncompressed_length;
//	    opaque compressed_certificate_message<1..2^24-1>;
//	} CompressedCertificate;
//
// It returns an error for an unknown algorithm, for a length above
// MaxUncompressedCertificateBytes, for bytes that the algorithm refuses, and for an output
// whose length differs from the stated one. RFC 8879 section 4 requires the receiver to
// abort in the last case.
// It reads at most the stated length plus one byte of output. The memory bound has two
// parts. The zstd decoder allocates its whole window at once, so a zstd stream costs at most
// zstdMaxWindowBytes plus the output. The brotli reader grows its history with the output,
// so a brotli bomb costs a small multiple of the 1 MiB output bound, about 8 MiB measured
// on 2026-12-01 UTC. It never panics.
func DecompressCertificate(body []byte) ([]byte, error) {
	if len(body) < compressedCertificateHeaderLength {
		return nil, fmt.Errorf("parser: the compressed certificate holds %d bytes, and its header needs %d",
			len(body), compressedCertificateHeaderLength)
	}

	algorithm := uint16(body[0])<<8 | uint16(body[1])
	uncompressedLength := int(body[2])<<16 | int(body[3])<<8 | int(body[4])
	compressedLength := int(body[5])<<16 | int(body[6])<<8 | int(body[7])

	if uncompressedLength < 1 || uncompressedLength > MaxUncompressedCertificateBytes {
		return nil, fmt.Errorf("parser: the compressed certificate states %d uncompressed bytes, and the bound is 1 to %d",
			uncompressedLength, MaxUncompressedCertificateBytes)
	}

	if compressedLength < 1 || compressedCertificateHeaderLength+compressedLength > len(body) {
		return nil, fmt.Errorf("parser: the compressed certificate states %d compressed bytes, and the body holds %d",
			compressedLength, len(body)-compressedCertificateHeaderLength)
	}

	compressed := body[compressedCertificateHeaderLength : compressedCertificateHeaderLength+compressedLength]

	var (
		reader io.Reader
		err    error
	)

	switch algorithm {
	case TLSCertificateCompressionZlib:
		var zlibReader io.ReadCloser

		zlibReader, err = zlib.NewReader(bytes.NewReader(compressed))
		if err == nil {
			defer func() { _ = zlibReader.Close() }()

			reader = zlibReader
		}
	case TLSCertificateCompressionBrotli:
		var brotliReader *brotli.Reader

		brotliReader, err = brotli.NewReader(bytes.NewReader(compressed), nil)
		if err == nil {
			defer func() { _ = brotliReader.Close() }()

			reader = brotliReader
		}
	case TLSCertificateCompressionZstd:
		var zstdReader *zstd.Decoder

		zstdReader, err = zstd.NewReader(bytes.NewReader(compressed),
			zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(zstdMaxWindowBytes))
		if err == nil {
			defer zstdReader.Close()

			reader = zstdReader
		}
	default:
		return nil, fmt.Errorf("parser: the compressed certificate names algorithm %d, and RFC 8879 names 1, 2 and 3", algorithm)
	}

	if err != nil {
		return nil, fmt.Errorf("parser: the compressed certificate does not open: %w", err)
	}

	// One byte more than the stated length proves an output that passes it. ReadAll grows
	// its buffer with the output, so the stated length allocates nothing by itself.
	message, err := io.ReadAll(io.LimitReader(reader, int64(uncompressedLength)+1))
	if err != nil {
		return nil, fmt.Errorf("parser: the compressed certificate does not decompress: %w", err)
	}

	if len(message) != uncompressedLength {
		return nil, errors.New("parser: the compressed certificate decompresses to a length that differs from the stated one")
	}

	return message, nil
}
