package ja4plus

import (
	"net"
	"testing"
	"time"
)

// quicCoalescedServerPayload returns a QUIC version 1 datagram that holds an Initial packet
// and a Handshake packet, each with a length field of four bytes.
func quicCoalescedServerPayload() []byte {
	initial := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}
	handshake := []byte{0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04}
	return append(initial, handshake...)
}

// TestJA4LReadsEveryQUICPacketOfACoalescedDatagram holds ruling #927 of 2026-12-01 UTC.
// `testdata/foxio/reference/wireshark/source/packet-ja4.c:1435` reads each `quic.long.packet_type` field of a frame,
// and the QUIC events of Zeek fire for each packet, so the Handshake packet behind the
// Initial packet fills point C. The port half is Crank-Git/ja4plus#826. Issue #927 supersedes
// ruling #449 for this case.
func TestJA4LReadsEveryQUICPacketOfACoalescedDatagram(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicLongHeaderPayload())
	a.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(a); len(results) != 0 {
		t.Fatalf("A: expected no results, got %v", results)
	}

	// One datagram fills point B with its Initial packet and point C with its Handshake packet.
	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicCoalescedServerPayload())
	b.Metadata().Timestamp = baseTime.Add(10 * time.Millisecond)
	if results, _ := fp.ProcessPacket(b); len(results) != 0 {
		t.Fatalf("B and C: expected no results, got %v", results)
	}

	d := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicHandshakePayload())
	d.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	results, err := fp.ProcessPacket(d)
	if err != nil {
		t.Fatalf("D: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("D: expected two results, got %v", results)
	}
	if results[1].Fingerprint != "JA4L-C=20000_55_quic" {
		t.Errorf("D: Fingerprint = %q, want %q", results[1].Fingerprint, "JA4L-C=20000_55_quic")
	}
}

// TestJA4LReadsNoPacketBeyondTheLengthOfACoalescedDatagram holds the bound of every length
// field. A length that passes the datagram ends the read, so the Handshake packet fills no
// point C.
func TestJA4LReadsNoPacketBeyondTheLengthOfACoalescedDatagram(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	payload := quicCoalescedServerPayload()
	payload[8] = 0x3f // The length of the Initial packet passes the datagram.

	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicLongHeaderPayload())
	a.Metadata().Timestamp = baseTime
	_, _ = fp.ProcessPacket(a)

	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, payload)
	b.Metadata().Timestamp = baseTime.Add(10 * time.Millisecond)
	_, _ = fp.ProcessPacket(b)

	d := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicHandshakePayload())
	d.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	if results, _ := fp.ProcessPacket(d); len(results) != 0 {
		t.Fatalf("D: expected no results without point C, got %v", results)
	}
}
