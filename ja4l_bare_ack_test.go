package ja4plus

import (
	"net"
	"testing"
	"time"
)

// TestJA4LWritesOneClientValueAtTheBareACK holds the ruling of #896.
//
// A TCP handshake followed by a client data packet writes one JA4L-C value, the bare-ACK
// value. The dissector writes that value alone. The second value of ruling #196 rested on
// the deleted `python/ja4.py:561` and `python/common.py:101`. The maintainer reversed ruling
// #196 on 2026-12-01 UTC in #896, and Crank-Git/ja4plus#826 holds the other half.
func TestJA4LWritesOneClientValueAtTheBareACK(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{172, 130, 128, 76}
	serverIP := net.IP{54, 226, 182, 138}

	const (
		clientISN uint32 = 2717333804
		serverISN uint32 = 1253214926
	)

	synPkt := buildTCPStreamPacket(t, clientIP, serverIP, 64, 55318, 443, true, false, clientISN, 0, nil)
	synPkt.Metadata().Timestamp = baseTime
	_, _ = fp.ProcessPacket(synPkt)

	synAckPkt := buildTCPStreamPacket(t, serverIP, clientIP, 238, 443, 55318, true, true, serverISN, clientISN+1, nil)
	synAckPkt.Metadata().Timestamp = baseTime.Add(1563 * time.Microsecond)
	_, _ = fp.ProcessPacket(synAckPkt)

	ackPkt := buildTCPStreamPacket(t, clientIP, serverIP, 64, 55318, 443, false, true, clientISN+1, serverISN+1, nil)
	ackPkt.Metadata().Timestamp = baseTime.Add(5918 * time.Microsecond)
	results, err := fp.ProcessPacket(ackPkt)
	if err != nil {
		t.Fatalf("bare ACK: unexpected error: %v", err)
	}
	if got := ja4lLastFingerprint(t, results); got != "JA4L-C=2177_64" {
		t.Errorf("bare ACK: Fingerprint = %q, want %q", got, "JA4L-C=2177_64")
	}

	clientHello := []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc}
	helloPkt := buildTCPStreamPacket(t, clientIP, serverIP, 64, 55318, 443, false, true, clientISN+1, serverISN+1, clientHello)
	helloPkt.Metadata().Timestamp = baseTime.Add(5925 * time.Microsecond)
	results, err = fp.ProcessPacket(helloPkt)
	if err != nil {
		t.Fatalf("Client Hello: unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("Client Hello: expected no second JA4L-C value, got %v", results)
	}
}
