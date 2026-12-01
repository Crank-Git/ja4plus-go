package ja4plus

import (
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
)

// TestJA4LWritesNoValueWhenTheFirstClientPayloadAfterEIsAnHTTPRequest holds
// `wireshark/source/packet-ja4.c:1385-1390`. The dissector fills point F on the first client
// payload after E, and it writes a value only when that packet is no HTTP request. So a
// request that fills F ends the connection without a value, and a later client packet
// writes none.
func TestJA4LWritesNoValueWhenTheFirstClientPayloadAfterEIsAnHTTPRequest(t *testing.T) {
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

	request := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	response := []byte("HTTP/1.1 200 OK\r\n\r\n")
	body := []byte("body-bytes")

	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 80, true, false, 1000, 0, nil), 0)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 57, 80, 12345, true, true, 5000, 1001, nil), 100*time.Millisecond)
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 80, false, true, 1001, 5001, nil), 200*time.Millisecond)

	clientNext := 1001 + uint32(len(request))
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 80, false, true, 1001, 5001, request), 210*time.Millisecond)

	serverNext := 5001 + uint32(len(response))
	if got := send(buildTCPStreamPacket(t, serverIP, clientIP, 57, 80, 12345, false, true, 5001, clientNext, response),
		250*time.Millisecond); len(got) != 0 {
		t.Errorf("the response frame wrote %v", ja4lFingerprints(got))
	}

	if got := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 80, false, true, clientNext, serverNext, request),
		270*time.Millisecond); len(got) != 0 {
		t.Errorf("the second request frame wrote %v", ja4lFingerprints(got))
	}

	clientNext += uint32(len(request))
	if got := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 80, false, true, clientNext, serverNext, body),
		300*time.Millisecond); len(got) != 0 {
		t.Errorf("the body frame wrote %v, and point F already holds the request frame", ja4lFingerprints(got))
	}
}
