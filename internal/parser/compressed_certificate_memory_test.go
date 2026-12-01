package parser

import (
	"errors"
	"runtime"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// compressedCertificateTestZstdFrame returns a zstd frame that declares the window of
// windowDescriptor and holds one raw block of one byte. RFC 8878 section 3.1.1.1.2 states
// the window descriptor: the exponent sits in the top five bits.
func compressedCertificateTestZstdFrame(windowDescriptor byte) []byte {
	return []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, windowDescriptor, 0x09, 0x00, 0x00, 'x'}
}

func TestDecompressCertificateRejectsAZstdWindowPastTheBound(t *testing.T) {
	// 0x70 declares a 16 MiB window, and 0xa0 declares a 1 GiB window.
	for _, descriptor := range []byte{0x70, 0xa0} {
		body := compressedCertificateTestBody(TLSCertificateCompressionZstd, 1, compressedCertificateTestZstdFrame(descriptor))

		_, err := DecompressCertificate(body)
		if !errors.Is(err, zstd.ErrWindowSizeExceeded) {
			t.Errorf("DecompressCertificate returned %v for window descriptor %#x, and it must return ErrWindowSizeExceeded", err, descriptor)
		}
	}
}

func TestDecompressCertificateHoldsEachDecoderToAMemoryBound(t *testing.T) {
	// The bound is the 8 MiB zstd window plus the 1 MiB output. The test allows 16 MiB for
	// the buffers that grow beside them.
	const memoryBound = 16 << 20

	bomb := compressedCertificateTestHex(t, brotliBombHex)

	for name, body := range map[string][]byte{
		"brotli": compressedCertificateTestBody(TLSCertificateCompressionBrotli, MaxUncompressedCertificateBytes, bomb),
		"zstd": compressedCertificateTestBody(TLSCertificateCompressionZstd, 1,
			compressedCertificateTestZstdFrame(0x68)),
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats

			runtime.ReadMemStats(&before)

			_, _ = DecompressCertificate(body)

			runtime.ReadMemStats(&after)

			if allocated := after.TotalAlloc - before.TotalAlloc; allocated > memoryBound {
				t.Fatalf("DecompressCertificate allocated %d bytes, and the bound is %d", allocated, memoryBound)
			}
		})
	}
}
