package ja4plus

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// ja4lPlan describes one TCP connection that the tests below play through a fingerprinter.
//
// Every offset counts from the base time, and the SYN leaves at the offset `Syn`. The client carries the
// initial sequence number 1000 and the server carries 5000, so every relative number of the
// handshake reads 1. Point D, E and F are the three packets that carry a payload.
type ja4lPlan struct {
	ClientTTL, ServerTTL uint8
	Syn, SynAck, Ack     time.Duration
	D, E, F              time.Duration
	ClientIP, ServerIP   net.IP
	ClientPort           uint16
	ServerPort           uint16
	ClientPayload        []byte
	ServerPayload        []byte
	// Skip names the packets that the plan leaves out, as the letters `A` (the bare ACK),
	// `D`, `E` and `F`.
	Skip string
}

const (
	ja4lClientISN uint32 = 1000
	ja4lServerISN uint32 = 5000
)

// playJA4L sends the packets of one plan, and it returns the results of each packet in order.
// The packets are the SYN, the SYN-ACK, the bare ACK, and the three payload packets D, E and F.
func playJA4L(t testing.TB, fp *JA4LFingerprinter, plan ja4lPlan) map[string][]FingerprintResult {
	t.Helper()

	if plan.ClientIP == nil {
		plan.ClientIP = net.IP{192, 168, 1, 1}
		plan.ServerIP = net.IP{10, 0, 0, 1}
	}

	if plan.ClientPort == 0 {
		plan.ClientPort = 12345
	}

	if plan.ServerPort == 0 {
		plan.ServerPort = 443
	}

	if plan.ClientTTL == 0 {
		plan.ClientTTL = 64
	}

	if plan.ServerTTL == 0 {
		plan.ServerTTL = 57
	}

	if plan.ClientPayload == nil {
		plan.ClientPayload = []byte("client-bytes")
	}

	if plan.ServerPayload == nil {
		plan.ServerPayload = []byte("server-bytes-longer")
	}

	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	results := make(map[string][]FingerprintResult)

	send := func(name string, packet gopacket.Packet, at time.Duration) {
		t.Helper()

		packet.Metadata().Timestamp = base.Add(at)

		got, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("packet %s: unexpected error: %v", name, err)
		}

		results[name] = got
	}

	clientNext := ja4lClientISN + 1
	serverNext := ja4lServerISN + 1

	send("SYN", buildTCPStreamPacket(t, plan.ClientIP, plan.ServerIP, plan.ClientTTL,
		plan.ClientPort, plan.ServerPort, true, false, ja4lClientISN, 0, nil), plan.Syn)
	send("SYN-ACK", buildTCPStreamPacket(t, plan.ServerIP, plan.ClientIP, plan.ServerTTL,
		plan.ServerPort, plan.ClientPort, true, true, ja4lServerISN, clientNext, nil), plan.SynAck)

	if !strings.Contains(plan.Skip, "A") {
		send("ACK", buildTCPStreamPacket(t, plan.ClientIP, plan.ServerIP, plan.ClientTTL,
			plan.ClientPort, plan.ServerPort, false, true, clientNext, serverNext, nil), plan.Ack)
	}

	if !strings.Contains(plan.Skip, "D") {
		send("D", buildTCPStreamPacket(t, plan.ClientIP, plan.ServerIP, plan.ClientTTL,
			plan.ClientPort, plan.ServerPort, false, true, clientNext, serverNext, plan.ClientPayload), plan.D)
		clientNext += uint32(len(plan.ClientPayload))
	}

	if !strings.Contains(plan.Skip, "E") {
		send("E", buildTCPStreamPacket(t, plan.ServerIP, plan.ClientIP, plan.ServerTTL,
			plan.ServerPort, plan.ClientPort, false, true, serverNext, clientNext, plan.ServerPayload), plan.E)
		serverNext += uint32(len(plan.ServerPayload))
	}

	if !strings.Contains(plan.Skip, "F") {
		send("F", buildTCPStreamPacket(t, plan.ClientIP, plan.ServerIP, plan.ClientTTL,
			plan.ClientPort, plan.ServerPort, false, true, clientNext, serverNext, plan.ClientPayload), plan.F)
	}

	return results
}

// ja4lFingerprints returns the fingerprint of each result, in order.
func ja4lFingerprints(results []FingerprintResult) []string {
	values := make([]string, 0, len(results))
	for _, result := range results {
		values = append(values, result.Fingerprint)
	}

	return values
}

// ja4lWantValues fails the test when the results do not hold exactly the wanted values.
func ja4lWantValues(t testing.TB, name string, results []FingerprintResult, want ...string) {
	t.Helper()

	got := ja4lFingerprints(results)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s: fingerprints = %v, want %v", name, got, want)
	}
}

// ja4lStandardPlan is the plan most tests use.
// The SYN-ACK arrives 100 ms after the SYN, and the bare ACK arrives 100 ms after the SYN-ACK.
// Point D follows the bare ACK by 10 ms, point E follows D by 40 ms, and point F follows E by
// 20 ms.
func ja4lStandardPlan() ja4lPlan {
	return ja4lPlan{
		SynAck: 100 * time.Millisecond,
		Ack:    200 * time.Millisecond,
		D:      210 * time.Millisecond,
		E:      250 * time.Millisecond,
		F:      270 * time.Millisecond,
	}
}

// TestJA4LWritesBothValuesOnTheSecondClientPayloadFrame holds ruling #888.
//
// A TCP connection that carries no HTTP request writes the server value and the client value
// on frame F, the second client packet that carries a payload. The third part of the server
// value is half the interval between points D and E. The third part of the client value is
// half the interval between points E and F. `wireshark/source/packet-ja4.c:1391-1417` states
// the rule, and the maintainer ruled on 2026-12-01 UTC in #888 that this library follows it.
// Crank-Git/ja4plus#826 holds the port half of the ruling.
func TestJA4LWritesBothValuesOnTheSecondClientPayloadFrame(t *testing.T) {
	results := playJA4L(t, NewJA4L(), ja4lStandardPlan())

	for _, name := range []string{"SYN", "SYN-ACK", "ACK", "D", "E"} {
		if len(results[name]) != 0 {
			t.Errorf("frame %s wrote %v, and only frame F writes a value", name, ja4lFingerprints(results[name]))
		}
	}

	// Part a of the server value is half of 100 ms, and part a of the client value is half of
	// 100 ms. The third part of the server value is half of 40 ms, and the third part of the
	// client value is half of 20 ms.
	ja4lWantValues(t, "frame F", results["F"], "JA4L-S=50000_57_20000", "JA4L-C=50000_64_10000")
}

// TestJA4LWritesNoValueWhenNoBareACKFillsPointC holds the gate of the application points.
// `wireshark/source/packet-ja4.c:1341` tests that point C holds a time before it reads a
// payload packet, and `:1323` tests that the bare ACK alone fills point C.
func TestJA4LWritesNoValueWhenNoBareACKFillsPointC(t *testing.T) {
	plan := ja4lStandardPlan()
	plan.Skip = "A"

	results := playJA4L(t, NewJA4L(), plan)

	for name, got := range results {
		if len(got) != 0 {
			t.Errorf("frame %s wrote %v, and the connection has no point C", name, ja4lFingerprints(got))
		}
	}
}

// TestJA4LWritesNoValueBeforeTheSecondClientPayloadPacket holds the frame of the value.
// A connection that ends after the first server payload packet writes no value, because the
// dissector writes the value on frame F alone.
func TestJA4LWritesNoValueBeforeTheSecondClientPayloadPacket(t *testing.T) {
	plan := ja4lStandardPlan()
	plan.Skip = "F"

	for name, got := range playJA4L(t, NewJA4L(), plan) {
		if len(got) != 0 {
			t.Errorf("frame %s wrote %v, and the connection has no frame F", name, ja4lFingerprints(got))
		}
	}
}

// TestJA4LWritesTheValueOnTheServerPayloadFrameOfAnHTTPConnection holds the token of ruling
// #888. A server packet that the dissector reads as HTTP writes both values on frame E, and
// the third part is the literal `tcp`. `wireshark/source/packet-ja4.c:1359-1381` states it.
//
// The dissector finds the HTTP protocol item for a packet that carries a request alone, so
// the test sends a request from the server. `TestJA4LWritesNoValueOnTheResponseFrameOfAnHTTPConnection`
// holds the common case.
func TestJA4LWritesTheValueOnTheServerPayloadFrameOfAnHTTPConnection(t *testing.T) {
	plan := ja4lStandardPlan()
	plan.ServerPayload = []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")

	results := playJA4L(t, NewJA4L(), plan)

	ja4lWantValues(t, "frame E", results["E"], "JA4L-S=50000_57_tcp", "JA4L-C=50000_64_tcp")

	// Frame F carries no request, so it writes its own value. The test of frame F reads the
	// packet of frame F alone, and `wireshark/source/packet-ja4.c:1385-1390` holds it.
	ja4lWantValues(t, "frame F", results["F"], "JA4L-S=50000_57_20000", "JA4L-C=50000_64_10000")
}

// TestJA4LWritesNoValueOnTheResponseFrameOfAnHTTPConnection holds the evidence of the
// per-packet vector. Frame 6 of `https-connect.pcap` holds an HTTP response, and the vector
// holds no value there. The dissector finds the HTTP protocol item for a request alone, so a
// response frame does not write the `tcp` token, and the value reaches frame F.
func TestJA4LWritesNoValueOnTheResponseFrameOfAnHTTPConnection(t *testing.T) {
	plan := ja4lStandardPlan()
	plan.ClientPayload = []byte("CONNECT example.com:443 HTTP/1.0\r\n\r\n")
	plan.ServerPayload = []byte("HTTP/1.0 200 OK\r\n\r\n")

	results := playJA4L(t, NewJA4L(), plan)

	if len(results["E"]) != 0 {
		t.Errorf("frame E wrote %v, and an HTTP response writes no value", ja4lFingerprints(results["E"]))
	}

	// Frame F holds a second request here, and a request writes no value either.
	if len(results["F"]) != 0 {
		t.Errorf("frame F wrote %v, and a request writes no value", ja4lFingerprints(results["F"]))
	}
}

// TestJA4LWritesTheValueOnAClientPayloadFrameAfterAnHTTPResponse holds `https-connect.pcap`:
// the Client Hello that follows an HTTP response writes the value on frame F.
func TestJA4LWritesTheValueOnAClientPayloadFrameAfterAnHTTPResponse(t *testing.T) {
	fp := NewJA4L()
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP, serverIP := net.IP{192, 168, 1, 1}, net.IP{10, 0, 0, 1}

	send := func(packet gopacket.Packet, at time.Duration) []FingerprintResult {
		packet.Metadata().Timestamp = base.Add(at)
		got, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		return got
	}

	request := []byte("CONNECT example.com:443 HTTP/1.0\r\n\r\n")
	response := []byte("HTTP/1.0 200 OK\r\n\r\n")
	hello := []byte{0x16, 0x03, 0x01, 0x00, 0x01, 0x01}

	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 8080, true, false, 1000, 0, nil), 0)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 57, 8080, 12345, true, true, 5000, 1001, nil), 100*time.Millisecond)
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 8080, false, true, 1001, 5001, nil), 200*time.Millisecond)
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 8080, false, true, 1001, 5001, request), 210*time.Millisecond)

	if got := send(buildTCPStreamPacket(t, serverIP, clientIP, 57, 8080, 12345, false, true, 5001,
		1001+uint32(len(request)), response), 250*time.Millisecond); len(got) != 0 {
		t.Errorf("response frame wrote %v", ja4lFingerprints(got))
	}

	got := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 8080, false, true,
		1001+uint32(len(request)), 5001+uint32(len(response)), hello), 270*time.Millisecond)
	ja4lWantValues(t, "Client Hello frame", got, "JA4L-S=50000_57_20000", "JA4L-C=50000_64_10000")
}

// TestJA4LReadsThePayloadRolesFromTheHandshake holds the roles of points D and E.
// `wireshark/source/packet-ja4.c:434-441` reads a packet by the ports that the SYN fixed. The
// first server payload packet fills no point D, so the next client payload packet fills it,
// and the connection never reaches frame F.
func TestJA4LReadsThePayloadRolesFromTheHandshake(t *testing.T) {
	plan := ja4lStandardPlan()
	// The first payload packet comes from the server, so it fills no point.
	plan.Skip = "D"

	results := playJA4L(t, NewJA4L(), plan)

	for name, got := range results {
		if len(got) != 0 {
			t.Errorf("frame %s wrote %v, and a server packet fills no point D", name, ja4lFingerprints(got))
		}
	}
}

// TestTheBareACKTestReadsTheFlagsOfTheDissector holds the flag byte of the test.
// `wireshark/source/packet-ja4.c:1282` clears the bits `0x1C0` before every comparison, so
// the bits of `NS`, `CWR` and `ECE` do not bar the bare ACK. Every other flag does, and so
// does a payload.
func TestTheBareACKTestReadsTheFlagsOfTheDissector(t *testing.T) {
	cases := []struct {
		name   string
		layer  layers.TCP
		isBare bool
	}{
		{"ACK alone", layers.TCP{ACK: true}, true},
		{"ACK with the congestion bits", layers.TCP{ACK: true, NS: true, CWR: true, ECE: true}, true},
		{"ACK with PSH", layers.TCP{ACK: true, PSH: true}, false},
		{"ACK with FIN", layers.TCP{ACK: true, FIN: true}, false},
		{"ACK with RST", layers.TCP{ACK: true, RST: true}, false},
		{"ACK with URG", layers.TCP{ACK: true, URG: true}, false},
		{"SYN with ACK", layers.TCP{ACK: true, SYN: true}, false},
		{"no flag", layers.TCP{}, false},
		{"ACK with a payload", layers.TCP{ACK: true, BaseLayer: layers.BaseLayer{Payload: []byte{1}}}, false},
	}

	for _, c := range cases {
		if got := holdsABareACK(&c.layer); got != c.isBare {
			t.Errorf("%s: holdsABareACK = %t, want %t", c.name, got, c.isBare)
		}
	}
}

// TestTheDissectorFindsTheHTTPItemOfARequestAlone holds the HTTP test of frames E and F.
// The plugin primes the request fields alone, so a request carries the HTTP item and a
// response carries none. `https-connect.pcap` frame 6 proves the second half.
func TestTheDissectorFindsTheHTTPItemOfARequestAlone(t *testing.T) {
	if !dissectedAsHTTP([]byte("GET / HTTP/1.1\r\n\r\n")) {
		t.Error("a request is read as no HTTP packet")
	}

	if dissectedAsHTTP([]byte("HTTP/1.0 200 OK\r\n\r\n")) {
		t.Error("a response is read as an HTTP packet")
	}

	if dissectedAsHTTP([]byte{0x16, 0x03, 0x01}) {
		t.Error("a Client Hello is read as an HTTP packet")
	}
}
