package ja4plus

import (
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
)

// playJA4LWithRetransmissions plays one TCP connection whose SYN and SYN-ACK each repeat
// once with another time-to-live. It returns the values that frame F writes.
//
// The retransmissions carry the initial sequence number of the first packet, so the
// fingerprinter reads them as repeats and never as a second connection.
func playJA4LWithRetransmissions(t *testing.T, retransmitSYN, retransmitSYNACK bool) []FingerprintResult {
	t.Helper()

	fp := NewJA4L()
	client, server := net.IP{192, 168, 1, 1}, net.IP{10, 0, 0, 1}
	const clientPort, serverPort = 12345, 443

	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientNext, serverNext := ja4lClientISN+1, ja4lServerISN+1
	payload := []byte("client-bytes")
	serverPayload := []byte("server-bytes-longer")

	var last []FingerprintResult

	send := func(packet gopacket.Packet, at time.Duration) {
		t.Helper()

		packet.Metadata().Timestamp = base.Add(at)

		got, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		last = got
	}

	syn := func(ttl uint8, at time.Duration) {
		send(buildTCPStreamPacket(t, client, server, ttl, clientPort, serverPort, true, false, ja4lClientISN, 0, nil), at)
	}
	synAck := func(ttl uint8, at time.Duration) {
		send(buildTCPStreamPacket(t, server, client, ttl, serverPort, clientPort, true, true, ja4lServerISN, clientNext, nil), at)
	}

	syn(64, 0)

	if retransmitSYN {
		syn(50, 30*time.Millisecond)
	}

	synAck(57, 100*time.Millisecond)

	if retransmitSYNACK {
		synAck(40, 150*time.Millisecond)
	}

	send(buildTCPStreamPacket(t, client, server, 64, clientPort, serverPort, false, true, clientNext, serverNext, nil), 200*time.Millisecond)
	send(buildTCPStreamPacket(t, client, server, 64, clientPort, serverPort, false, true, clientNext, serverNext, payload), 210*time.Millisecond)
	clientNext += uint32(len(payload))

	send(buildTCPStreamPacket(t, server, client, 57, serverPort, clientPort, false, true, serverNext, clientNext, serverPayload), 250*time.Millisecond)
	serverNext += uint32(len(serverPayload))

	send(buildTCPStreamPacket(t, client, server, 64, clientPort, serverPort, false, true, clientNext, serverNext, payload), 270*time.Millisecond)

	return last
}

// TestJA4LKeepsTheTimeToLiveOfTheFirstSYN holds ruling #919, and Crank-Git/ja4plus#814 holds the port half. A retransmitted SYN with
// another time-to-live leaves the client value at the first SYN, as
// `zeek/scripts/fingerprints/ja4l/main.zeek:91-95` does. The dissector overwrites the
// value at `wireshark/source/packet-ja4.c:1293`, and the ruling declines that behavior.
func TestJA4LKeepsTheTimeToLiveOfTheFirstSYN(t *testing.T) {
	got := playJA4LWithRetransmissions(t, true, false)
	ja4lWantValues(t, "frame F", got, "JA4L-S=50000_57_20000", "JA4L-C=50000_64_10000")
}

// TestJA4LKeepsTheTimeToLiveOfTheFirstSYNACK holds ruling #919, and Crank-Git/ja4plus#814 holds the port half. A retransmitted SYN-ACK
// with another time-to-live leaves the server value at the first SYN-ACK, as
// `zeek/scripts/fingerprints/ja4l/main.zeek:100-104` does. The dissector overwrites the
// value at `wireshark/source/packet-ja4.c:1307`, and the ruling declines that behavior.
func TestJA4LKeepsTheTimeToLiveOfTheFirstSYNACK(t *testing.T) {
	got := playJA4LWithRetransmissions(t, false, true)
	ja4lWantValues(t, "frame F", got, "JA4L-S=50000_57_20000", "JA4L-C=50000_64_10000")
}

// TestJA4LKeepsBothFirstTimesToLiveWhenBothPacketsRepeat holds ruling #919 for a
// connection whose SYN and SYN-ACK both repeat.
func TestJA4LKeepsBothFirstTimesToLiveWhenBothPacketsRepeat(t *testing.T) {
	got := playJA4LWithRetransmissions(t, true, true)
	ja4lWantValues(t, "frame F", got, "JA4L-S=50000_57_20000", "JA4L-C=50000_64_10000")
}
