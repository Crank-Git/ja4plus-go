package ja4plus

import (
	"bytes"
	"strings"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
)

// ja4hKelvinMkcol holds the Kelvin sign U+212A where MKCOL holds the letter K. Unicode
// folds that sign to `k`, and `g_ascii_strcasecmp` at `wireshark/source/packet-ja4.c:1160`
// folds ASCII letters alone, so the dissector finds no method in this string.
const ja4hKelvinMkcol = "MKCOL"

// The dissector has no port half, because the port decrypts no traffic. The port's issue
// Crank-Git/ja4plus#830 holds the method table question of #906.
func TestJA4H_WritesZeroZeroForAMethodThatOnlyUnicodeFoldsToATableMethod(t *testing.T) {
	got := ja4hPartA(&parser.HTTPRequest{Method: ja4hKelvinMkcol, Version: "HTTP/1.1"})
	if !strings.HasPrefix(got, "0011nn") {
		t.Errorf("method %q: part a = %q, want prefix 0011nn", ja4hKelvinMkcol, got)
	}
}

func TestJA4H_WritesZeroZeroForAnHTTP2MethodThatOnlyUnicodeFoldsToATableMethod(t *testing.T) {
	random := bytes.Repeat([]byte{0x2c}, 32)
	handshake := bytes.Repeat([]byte{0x71}, 32)
	application := bytes.Repeat([]byte{0x35}, 32)

	buffer := &bytes.Buffer{}
	encoder := hpack.NewEncoder(buffer)

	block := ja4hHTTP2Block(t, encoder, buffer,
		":method", ja4hKelvinMkcol, ":authority", "example.test", ":scheme", "https", ":path", "/")

	packets := ja4hHTTP2Connection(t, random, handshake, application, [][]byte{
		append([]byte(parser.HTTP2ClientPreface), 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00),
		ja4hHTTP2HeadersFrame(1, block),
	})

	processor := NewProcessor(WithKeyLog(ja4hHTTP2KeyLog(t, random, handshake, application)))

	var values []string

	for index, packet := range packets {
		results, err := processor.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("ProcessPacket returned %v for packet %d", err, index+1)
		}

		values = append(values, ja4hHTTP2Fingerprints(results)...)
	}

	if len(values) != 1 {
		t.Fatalf("the run produced %d JA4H values %v, and the stream carries one request", len(values), values)
	}

	if !strings.HasPrefix(values[0], "0020nn") {
		t.Errorf("the HTTP/2 method %q wrote %q, want prefix 0020nn", ja4hKelvinMkcol, values[0])
	}
}
