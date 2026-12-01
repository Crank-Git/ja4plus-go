package ja4plus

import (
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// handshakeSequenceNumbers returns the sequence number and the acknowledgment number that
// one packet of a three-way handshake carries.
//
// The client measurement point reads the relative sequence number and the relative
// acknowledgment number, so a packet that carries no realistic number reaches no client
// point. Both endpoints open at the initial sequence number 0, which makes every relative
// number of the handshake read 1.
func handshakeSequenceNumbers(syn, ack bool) (uint32, uint32) {
	switch {
	case syn && !ack:
		return 0, 0
	case syn && ack:
		return 0, 1
	default:
		return 1, 1
	}
}

// buildTCPPacketWithIPs builds a TCP packet with specified IPs and TTL.
func buildTCPPacketWithIPs(t testing.TB, srcIP, dstIP net.IP, ttl uint8, srcPort, dstPort uint16, syn, ack bool) gopacket.Packet {
	t.Helper()
	seq, acknum := handshakeSequenceNumbers(syn, ack)
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Protocol: layers.IPProtocolTCP,
		Version:  4,
		TTL:      ttl,
	}
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		SYN:     syn,
		ACK:     ack,
		Seq:     seq,
		Ack:     acknum,
		Window:  65535,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		t.Fatalf("failed to serialize packet: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// TestJA4L_FullHandshake plays one TCP connection and reads the two values of frame F.
// The handshake and the first two payload packets write no value. Ruling #888 moved both
// values to frame F, as `wireshark/source/packet-ja4.c:1391-1417` does.
func TestJA4L_FullHandshake(t *testing.T) {
	plan := ja4lStandardPlan()
	plan.ServerTTL = 64

	results := playJA4L(t, NewJA4L(), plan)

	for _, name := range []string{"SYN", "SYN-ACK", "ACK", "D", "E"} {
		if len(results[name]) != 0 {
			t.Errorf("%s: expected no results, got %v", name, ja4lFingerprints(results[name]))
		}
	}

	ja4lWantValues(t, "frame F", results["F"], "JA4L-S=50000_64_20000", "JA4L-C=50000_64_10000")

	for _, result := range results["F"] {
		if result.Type != "ja4l" {
			t.Errorf("type got %q, want %q", result.Type, "ja4l")
		}
	}
}

func TestJA4L_SYNOnly(t *testing.T) {
	fp := NewJA4L()
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}
	synPkt := buildTCPPacketWithIPs(t, clientIP, serverIP, 64, 12345, 80, true, false)
	synPkt.Metadata().Timestamp = time.Now()
	results, err := fp.ProcessPacket(synPkt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("SYN only: expected no results, got %d", len(results))
	}
}

func TestJA4L_MissingSYN(t *testing.T) {
	fp := NewJA4L()
	serverIP := net.IP{10, 0, 0, 1}
	clientIP := net.IP{192, 168, 1, 1}
	// Send SYN-ACK without prior SYN
	synAckPkt := buildTCPPacketWithIPs(t, serverIP, clientIP, 64, 80, 12345, true, true)
	synAckPkt.Metadata().Timestamp = time.Now()
	results, err := fp.ProcessPacket(synAckPkt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("missing SYN: expected no results, got %d", len(results))
	}
}

// TestJA4L_MinimumLatency holds the value of a zero interval. Issue #809 removed a floor
// of 1, and each FoxIO implementation writes 0 for this interval.
func TestJA4L_MinimumLatency(t *testing.T) {
	// Every point carries the timestamp of the SYN, so every interval is zero.
	results := playJA4L(t, NewJA4L(), ja4lPlan{})

	ja4lWantValues(t, "frame F", results["F"], "JA4L-S=0_57_0", "JA4L-C=0_64_0")
}

// TestJA4LWritesNoSecondValueForARepeatedBareACK holds the client point rule on a repeated
// bare ACK.
//
// A repeated bare ACK holds the relative sequence number `1` and the relative
// acknowledgment number `1`, and the point already sits on the first one. The point never
// moves, so the client value reads the first bare ACK. The maintainer ruled on 2026-12-01 UTC
// in #896 that the point never moves, and that ruling reverses #196.
func TestJA4LWritesNoSecondValueForARepeatedBareACK(t *testing.T) {
	fp := NewJA4L()
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	send := func(packet gopacket.Packet, at time.Duration) []FingerprintResult {
		packet.Metadata().Timestamp = base.Add(at)
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		return results
	}

	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, true, false, 1000, 0, nil), 0)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 64, 443, 12345, true, true, 5000, 1001, nil), 50*time.Millisecond)
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, 1001, 5001, nil), 100*time.Millisecond)

	// A second bare ACK 50 ms later moves no point.
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, 1001, 5001, nil), 150*time.Millisecond)

	payload := []byte("client-bytes")
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, 1001, 5001, payload), 160*time.Millisecond)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 64, 443, 12345, false, true, 5001, 1013, payload), 200*time.Millisecond)
	results := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, 1013, 5013, payload), 210*time.Millisecond)

	// Part a of the client value is half of the 50 ms between the SYN-ACK and the first bare ACK.
	ja4lWantValues(t, "frame F", results, "JA4L-S=25000_64_20000", "JA4L-C=25000_64_5000")
}

func TestJA4L_Reset(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	synPkt := buildTCPPacketWithIPs(t, clientIP, serverIP, 64, 12345, 443, true, false)
	synPkt.Metadata().Timestamp = baseTime
	_, _ = fp.ProcessPacket(synPkt)

	synAckPkt := buildTCPPacketWithIPs(t, serverIP, clientIP, 64, 443, 12345, true, true)
	synAckPkt.Metadata().Timestamp = baseTime.Add(100 * time.Millisecond)
	_, _ = fp.ProcessPacket(synAckPkt)

	// Issue #25 removed the results slice, so the connection table is the only state that
	// Reset clears.
	if len(fp.connections) != 1 {
		t.Fatalf("expected 1 connection before reset, got %d", len(fp.connections))
	}

	fp.Reset()

	if len(fp.connections) != 0 {
		t.Errorf("expected 0 connections after reset, got %d", len(fp.connections))
	}
}

func buildTCPPacketWithIPv6(t *testing.T, srcIP, dstIP net.IP, hopLimit uint8, srcPort, dstPort uint16, syn, ack bool) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: []byte{0, 0, 0, 0, 0, 1}, DstMAC: []byte{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{SrcIP: srcIP, DstIP: dstIP, NextHeader: layers.IPProtocolTCP, HopLimit: hopLimit}
	seq, acknum := handshakeSequenceNumbers(syn, ack)
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), SYN: syn, ACK: ack, Seq: seq, Ack: acknum, Window: 65535}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		t.Fatalf("failed to serialize IPv6 packet: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// TestJA4L_IPv6Handshake holds the observed time-to-live ruling of #128.
//
// The maintainer ruled on 2026-08-11 UTC, in the second comment of #128. The library reads
// the IPv6 hop limit as the observed time-to-live, and it writes JA4L over IPv6. That is
// candidate 1 of the issue, and the library declines the Wireshark restriction to IPv4.
//
// The references split two against one. `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:94` and
// `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:146` read `rp$ip6$hlim`, and `testdata/foxio-record/reference/rust/ja4/src/time.rs:66` reads
// `ipv6.hlim`. `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1218` reads `ip.ttl` alone, and it holds no
// IPv6 branch. `JA4L.png` labels part b `Observed TTL`, and it names no address family.
//
// The maintainer records the answer as a reading of the port, and not as a ruling of this
// project. The port reads the hop limit at `ja4plus/utils/packet_utils.py:134-144`, at the
// port commit `21299645366591331eb93155355b65a76a3729f3`. The port's own prose records no
// rule for IPv6, so the port's code is the whole evidence.
//
// `GetIPInfo` in `internal/parser/packet.go` returns the hop limit, and this test proves
// that an IPv6 connection reaches a value. #128 is the reversal path, and a reversal changes
// the port as well.
func TestJA4L_IPv6Handshake(t *testing.T) {
	plan := ja4lStandardPlan()
	plan.ClientIP = net.ParseIP("2001:db8::1")
	plan.ServerIP = net.ParseIP("2001:db8::2")
	plan.ServerTTL = 64

	results := playJA4L(t, NewJA4L(), plan)

	ja4lWantValues(t, "frame F", results["F"], "JA4L-S=50000_64_20000", "JA4L-C=50000_64_10000")

	for _, result := range results["F"] {
		if result.Type != "ja4l" {
			t.Errorf("type got %q, want %q", result.Type, "ja4l")
		}
	}
}

func TestJA4L_DistanceUtils(t *testing.T) {
	// CalculateDistance: latency_us * 0.128 / propagationFactor
	dist := CalculateDistance(1000, 1.6)
	expectedDist := (1000.0 * 0.128) / 1.6 // = 80.0
	if dist != expectedDist {
		t.Errorf("CalculateDistance(1000, 1.6) = %f, want %f", dist, expectedDist)
	}

	// CalculateDistanceKm: latency_us * 0.206 / propagationFactor
	distKm := CalculateDistanceKm(1000, 1.6)
	expectedDistKm := (1000.0 * 0.206) / 1.6 // = 128.75
	if distKm != expectedDistKm {
		t.Errorf("CalculateDistanceKm(1000, 1.6) = %f, want %f", distKm, expectedDistKm)
	}

	// EstimateOS
	osTests := []struct {
		ttl  uint8
		want string
	}{
		{50, "Mac, Linux, Phone, or IoT device (initial TTL: 64)"},
		{100, "Windows (initial TTL: 128)"},
		{200, "Cisco, F5, or Networking Device (initial TTL: 255)"},
	}
	for _, tt := range osTests {
		got := EstimateOS(tt.ttl)
		if got != tt.want {
			t.Errorf("EstimateOS(%d) = %q, want %q", tt.ttl, got, tt.want)
		}
	}

	// EstimateHopCount
	hopTests := []struct {
		ttl      uint8
		wantHops int
	}{
		{50, 14},  // 64 - 50
		{100, 28}, // 128 - 100
		{200, 55}, // 255 - 200
	}
	for _, tt := range hopTests {
		got := EstimateHopCount(tt.ttl)
		if got != tt.wantHops {
			t.Errorf("EstimateHopCount(%d) = %d, want %d", tt.ttl, got, tt.wantHops)
		}
	}
}

// TestJA4L_ServerAndClientAreDistinct guards against a regression where the server
// measurement and the client measurement collapse into one value. Frame F writes the server
// value first and the client value second, and the two values differ in label and in content.
func TestJA4L_ServerAndClientAreDistinct(t *testing.T) {
	plan := ja4lStandardPlan()
	plan.SynAck = 50 * time.Millisecond

	results := playJA4L(t, NewJA4L(), plan)["F"]
	if len(results) != 2 {
		t.Fatalf("frame F should emit 2 results, got %d", len(results))
	}

	// 1. The server value comes first and carries the JA4L-S label.
	if !strings.HasPrefix(results[0].Fingerprint, "JA4L-S=") {
		t.Errorf("server fingerprint = %q, want JA4L-S= prefix", results[0].Fingerprint)
	}

	// 2. The client value comes second and carries the JA4L-C label.
	if !strings.HasPrefix(results[1].Fingerprint, "JA4L-C=") {
		t.Errorf("client fingerprint = %q, want JA4L-C= prefix", results[1].Fingerprint)
	}

	// 3. Both results carry the same Type ("ja4l"). Consumers distinguish
	// them by the value prefix, not by Type. This matters for the
	// detail view, which displays all JA4L events on one timeline row.
	if results[0].Type != "ja4l" || results[1].Type != "ja4l" {
		t.Errorf("types = %q and %q, want ja4l for both", results[0].Type, results[1].Type)
	}

	// 4. Server and client values must be textually different.
	if results[0].Fingerprint == results[1].Fingerprint {
		t.Errorf("server and client fingerprints should differ, got %q for both", results[0].Fingerprint)
	}
}

// quicLongHeaderPayload returns the bytes of a QUIC version 1 long-header datagram.
// JA4L reads a UDP flow only when the flow carries a QUIC long header, so a UDP test of
// JA4L supplies this payload.
func quicLongHeaderPayload() []byte {
	return []byte{0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
}

// quicHandshakePayload returns the bytes of a QUIC version 1 Handshake datagram.
// The two client measurement points read a Handshake packet only, so a test of those two
// points supplies this payload. RFC 9000 Section 17.2 gives the type `0b10`.
func quicHandshakePayload() []byte {
	return []byte{0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00}
}

// ntpPayload returns the bytes of an NTP client message.
// `gre-sample.pcap` carries six such messages on port 123.
func ntpPayload() []byte {
	payload := make([]byte, 48)
	payload[0] = 0x1b
	return payload
}

// buildUDPPacketWithIPs builds a UDP packet with specified IPs/TTL/ports and payload.
func buildUDPPacketWithIPs(t *testing.T, srcIP, dstIP net.IP, ttl uint8, srcPort, dstPort uint16, payload []byte) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		SrcIP:    srcIP,
		DstIP:    dstIP,
		Protocol: layers.IPProtocolUDP,
		Version:  4,
		TTL:      ttl,
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: layers.UDPPort(dstPort),
	}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("failed to serialize udp packet: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// TestJA4LTimesAQUICFlowThatRunsAgainstTheKeyDirection regresses the bug where processUDP
// started the QUIC 4-point timing only for a packet in the lexicographic forward
// direction. The client address is the lexicographic larger one here, so every client
// packet runs against the direction of the key.
func TestJA4LTimesAQUICFlowThatRunsAgainstTheKeyDirection(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	// Packet 1 (A): client -> server at t=0
	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 443, quicLongHeaderPayload())
	a.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(a); len(results) != 0 {
		t.Fatalf("A: expected no results, got %d (%q)", len(results), results[0].Fingerprint)
	}

	// Packet 2 (B): server -> client at t=50ms — the frame carries no value, because
	// issue #447 moved the server emission to the point D frame.
	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	b.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	bResults, err := fp.ProcessPacket(b)
	if err != nil {
		t.Fatalf("B: %v", err)
	}
	if len(bResults) != 0 {
		t.Fatalf("B: expected no results, got %v", bResults)
	}

	// Packet 3 (C): server -> client at t=100ms (no result yet)
	c := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicHandshakePayload())
	c.Metadata().Timestamp = baseTime.Add(100 * time.Millisecond)
	if results, _ := fp.ProcessPacket(c); len(results) != 0 {
		t.Fatalf("C: expected no results, got %d", len(results))
	}

	// Packet 4 (D): client -> server at t=150ms — should emit JA4L-S and JA4L-C
	d := buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 443, quicHandshakePayload())
	d.Metadata().Timestamp = baseTime.Add(150 * time.Millisecond)
	dResults, err := fp.ProcessPacket(d)
	if err != nil {
		t.Fatalf("D: %v", err)
	}
	if len(dResults) != 2 {
		t.Fatalf("D: expected two results, got %v", dResults)
	}
	if !strings.HasPrefix(dResults[0].Fingerprint, "JA4L-S=") {
		t.Fatalf("D: expected the JA4L-S result first, got %v", dResults)
	}
	if !strings.HasPrefix(dResults[1].Fingerprint, "JA4L-C=") {
		t.Fatalf("D: expected the JA4L-C result second, got %v", dResults)
	}
}

// TestJA4LFillsTheQUICClientPointsInTheReferenceDirection holds the rule that the
// reference states. `ja4plus/fingerprinters/ja4l.py:589-599` fills point C from a server
// packet and point D from a client packet, and the client packet completes the value.
// The three `tls3.pcapng` JA4L-C entries reach no value while the two points are
// reversed. Issue #186 holds the reading.
func TestJA4LFillsTheQUICClientPointsInTheReferenceDirection(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	// Point A. The client packet carries a TTL that no other packet of the flow carries,
	// so the client value proves which TTL it reports.
	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicLongHeaderPayload())
	a.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(a); len(results) != 0 {
		t.Fatalf("A: expected no results, got %v", results)
	}

	// Point B. The server packet fills the server point, and the point D frame carries the
	// server value. Issue #447 holds that frame.
	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	b.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	bResults, err := fp.ProcessPacket(b)
	if err != nil {
		t.Fatalf("B: %v", err)
	}
	if len(bResults) != 0 {
		t.Fatalf("B: expected no results, got %v", bResults)
	}

	// Point C. The server Handshake packet fills the point, and it completes no value.
	c := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicHandshakePayload())
	c.Metadata().Timestamp = baseTime.Add(100 * time.Millisecond)
	if results, _ := fp.ProcessPacket(c); len(results) != 0 {
		t.Fatalf("C: expected no results, got %v", results)
	}

	// Point D. The client Handshake packet completes the client value.
	d := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicHandshakePayload())
	d.Metadata().Timestamp = baseTime.Add(150 * time.Millisecond)
	dResults, err := fp.ProcessPacket(d)
	if err != nil {
		t.Fatalf("D: %v", err)
	}
	if len(dResults) != 2 {
		t.Fatalf("D: expected two results, got %v", dResults)
	}
	if dResults[1].Fingerprint != "JA4L-C=25000_55_quic" {
		t.Errorf("D: Fingerprint = %q, want %q", dResults[1].Fingerprint, "JA4L-C=25000_55_quic")
	}
}

// TestJA4LMovesTheQUICClientPointToTheLastServerPacket holds the rule that the reference
// states. `ja4plus/fingerprinters/ja4l.py:591-593` writes point C for every server packet
// that leads point D, so the last server packet supplies the point.
// Issue #186 holds the reading.
func TestJA4LMovesTheQUICClientPointToTheLastServerPacket(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicLongHeaderPayload())
	a.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(a); len(results) != 0 {
		t.Fatalf("A: expected no results, got %v", results)
	}

	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	b.Metadata().Timestamp = baseTime.Add(10 * time.Millisecond)
	if results, _ := fp.ProcessPacket(b); len(results) != 0 {
		t.Fatalf("B: expected no results, got %v", results)
	}

	// The server sends two more Handshake packets. The second of them supplies point C.
	for _, offset := range []time.Duration{20, 30} {
		server := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicHandshakePayload())
		server.Metadata().Timestamp = baseTime.Add(offset * time.Millisecond)
		if results, _ := fp.ProcessPacket(server); len(results) != 0 {
			t.Fatalf("server packet at %dms: expected no results, got %v", offset, results)
		}
	}

	// The client packet measures against the last server packet, at 30ms and not at 20ms.
	d := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicHandshakePayload())
	d.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	dResults, err := fp.ProcessPacket(d)
	if err != nil {
		t.Fatalf("D: %v", err)
	}
	if len(dResults) != 2 {
		t.Fatalf("D: expected two results, got %v", dResults)
	}
	if dResults[1].Fingerprint != "JA4L-C=10000_55_quic" {
		t.Errorf("D: Fingerprint = %q, want %q", dResults[1].Fingerprint, "JA4L-C=10000_55_quic")
	}

	// Point C stops at point D, so a later server packet moves nothing.
	late := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicHandshakePayload())
	late.Metadata().Timestamp = baseTime.Add(60 * time.Millisecond)
	if results, _ := fp.ProcessPacket(late); len(results) != 0 {
		t.Fatalf("late server packet: expected no results, got %v", results)
	}
}

// TestJA4LFillsTheQUICClientPointsOnlyFromAHandshakePacket holds the rule that the
// reference states. `ja4plus/fingerprinters/ja4l.py:580-581` returns None for every
// long-header packet type except a Handshake packet, so an Initial packet fills neither
// client point. `tls3.pcapng` stream 25 holds a JA4L-C value that the vector does not
// hold while the gate is absent. Issue #186 holds the reading.
func TestJA4LFillsTheQUICClientPointsOnlyFromAHandshakePacket(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicLongHeaderPayload())
	a.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(a); len(results) != 0 {
		t.Fatalf("A: expected no results, got %v", results)
	}

	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	b.Metadata().Timestamp = baseTime.Add(10 * time.Millisecond)
	if results, _ := fp.ProcessPacket(b); len(results) != 0 {
		t.Fatalf("B: expected no results, got %v", results)
	}

	// A second server Initial packet fills no point, so the client packet that follows it
	// completes no value.
	serverInitial := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	serverInitial.Metadata().Timestamp = baseTime.Add(20 * time.Millisecond)
	if results, _ := fp.ProcessPacket(serverInitial); len(results) != 0 {
		t.Fatalf("server Initial: expected no results, got %v", results)
	}

	clientInitial := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicLongHeaderPayload())
	clientInitial.Metadata().Timestamp = baseTime.Add(30 * time.Millisecond)
	if results, _ := fp.ProcessPacket(clientInitial); len(results) != 0 {
		t.Fatalf("client Initial: expected no results, got %v", results)
	}

	// The two Handshake packets do fill the two points, which proves the packet type is the
	// one thing that separates the two pairs.
	serverHandshake := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicHandshakePayload())
	serverHandshake.Metadata().Timestamp = baseTime.Add(40 * time.Millisecond)
	if results, _ := fp.ProcessPacket(serverHandshake); len(results) != 0 {
		t.Fatalf("server Handshake: expected no results, got %v", results)
	}

	clientHandshake := buildUDPPacketWithIPs(t, clientIP, serverIP, 55, 50000, 443, quicHandshakePayload())
	clientHandshake.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	results, err := fp.ProcessPacket(clientHandshake)
	if err != nil {
		t.Fatalf("client Handshake: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("client Handshake: expected two results, got %v", results)
	}
	if results[1].Fingerprint != "JA4L-C=5000_55_quic" {
		t.Errorf("client Handshake: Fingerprint = %q, want %q", results[1].Fingerprint, "JA4L-C=5000_55_quic")
	}
}

// TestJA4LReadsTheDirectionOfAUDPFlowFromThePort holds the rule that the reference
// states. `ja4plus/fingerprinters/ja4l.py:561-562` reads the direction from the UDP port
// alone, so a server packet that leads its client packet starts no measurement.
// Issue #173 holds the reading.
func TestJA4LReadsTheDirectionOfAUDPFlowFromThePort(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	serverIP := net.IP{10, 0, 0, 1}
	clientIP := net.IP{192, 168, 1, 1}

	// The server packet leads, and the port names it as the server.
	p1 := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	p1.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(p1); len(results) != 0 {
		t.Fatalf("p1: expected no results, got %v", results)
	}

	// The client packet fills the first measurement point, and it completes no value.
	p2 := buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 443, quicLongHeaderPayload())
	p2.Metadata().Timestamp = baseTime.Add(20 * time.Millisecond)
	if results, _ := fp.ProcessPacket(p2); len(results) != 0 {
		t.Fatalf("p2: expected no results, got %v", results)
	}

	// The next server packet fills the server point.
	p3 := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	p3.Metadata().Timestamp = baseTime.Add(40 * time.Millisecond)
	if r3, _ := fp.ProcessPacket(p3); len(r3) != 0 {
		t.Fatalf("p3: expected no results, got %v", r3)
	}

	// The two Handshake packets complete the connection, and the point D frame carries the
	// server value. Issue #447 holds that frame.
	p4 := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicHandshakePayload())
	p4.Metadata().Timestamp = baseTime.Add(60 * time.Millisecond)
	if r4, _ := fp.ProcessPacket(p4); len(r4) != 0 {
		t.Fatalf("p4: expected no results, got %v", r4)
	}

	p5 := buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 443, quicHandshakePayload())
	p5.Metadata().Timestamp = baseTime.Add(80 * time.Millisecond)
	r5, _ := fp.ProcessPacket(p5)
	if len(r5) != 2 || !strings.HasPrefix(r5[0].Fingerprint, "JA4L-S=") {
		t.Fatalf("p5: expected JA4L-S, got %v", r5)
	}

	// The server value measures the client packet against the server packet that follows
	// it, and never the server packet that leads it. 20 milliseconds halve to 10000.
	if r5[0].Fingerprint != "JA4L-S=10000_64_quic" {
		t.Errorf("p5: Fingerprint = %q, want %q", r5[0].Fingerprint, "JA4L-S=10000_64_quic")
	}
}

// TestJA4LProducesNoJA4LSForTheNTPFlowOfGreSamplePcap holds the rule that the reference
// states. `ja4plus/fingerprinters/ja4l.py:554-558` returns None when the UDP payload
// carries no QUIC long header, and an NTP message carries none.
// `gre-sample.pcap` carries six NTP messages on port 123, and the FoxIO vector holds no
// JA4L value and no JA4LS value for them. Issue #173 holds the reading.
func TestJA4LProducesNoJA4LSForTheNTPFlowOfGreSamplePcap(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	packets := []gopacket.Packet{
		buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 123, ntpPayload()),
		buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 123, 50000, ntpPayload()),
		buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 123, ntpPayload()),
		buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 123, 50000, ntpPayload()),
	}
	for i, packet := range packets {
		packet.Metadata().Timestamp = baseTime.Add(time.Duration(i) * 20 * time.Millisecond)
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if len(results) != 0 {
			t.Fatalf("packet %d: expected no results, got %v", i, results)
		}
	}
}

// TestJA4LProducesNoValueForANonQUICPayloadOnPort443 isolates the QUIC long-header gate.
// The two ports name a direction here, so the port rule admits this flow and the payload
// alone decides. The test fails when the gate goes away.
// `ja4plus/fingerprinters/ja4l.py:554-558` states the rule. Issue #173 holds the reading.
func TestJA4LProducesNoValueForANonQUICPayloadOnPort443(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	// The client packet carries no QUIC long header, so it fills no measurement point.
	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 443, ntpPayload())
	a.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(a); len(results) != 0 {
		t.Fatalf("a: expected no results, got %v", results)
	}

	// The server packet completes no value, because the first packet filled no point.
	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, ntpPayload())
	b.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	if results, _ := fp.ProcessPacket(b); len(results) != 0 {
		t.Fatalf("b: expected no results, got %v", results)
	}

	// The same two ports with a QUIC long header do produce a value, which proves the
	// payload is the one thing that separates the two runs. The point D frame carries the
	// server value, and issue #447 holds that frame.
	fp = NewJA4L()
	c := buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 443, quicLongHeaderPayload())
	c.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(c); len(results) != 0 {
		t.Fatalf("c: expected no results, got %v", results)
	}
	d := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicLongHeaderPayload())
	d.Metadata().Timestamp = baseTime.Add(50 * time.Millisecond)
	if dResults, _ := fp.ProcessPacket(d); len(dResults) != 0 {
		t.Fatalf("d: expected no results, got %v", dResults)
	}

	e := buildUDPPacketWithIPs(t, serverIP, clientIP, 64, 443, 50000, quicHandshakePayload())
	e.Metadata().Timestamp = baseTime.Add(70 * time.Millisecond)
	if results, _ := fp.ProcessPacket(e); len(results) != 0 {
		t.Fatalf("e: expected no results, got %v", results)
	}

	f := buildUDPPacketWithIPs(t, clientIP, serverIP, 64, 50000, 443, quicHandshakePayload())
	f.Metadata().Timestamp = baseTime.Add(90 * time.Millisecond)
	fResults, _ := fp.ProcessPacket(f)
	if len(fResults) != 2 || !strings.HasPrefix(fResults[0].Fingerprint, "JA4L-S=") {
		t.Fatalf("f: expected the JA4L-S result first, got %v", fResults)
	}
}

// TestJA4LProducesNoValueWhenBothUDPPortsAre443 holds the rule that the reference states.
// `ja4plus/fingerprinters/ja4l.py:563-566` returns None for such a flow, because the two
// ports name no server. Issue #173 holds the reading.
func TestJA4LProducesNoValueWhenBothUDPPortsAre443(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	one := net.IP{192, 168, 1, 1}
	two := net.IP{10, 0, 0, 1}

	p1 := buildUDPPacketWithIPs(t, one, two, 64, 443, 443, quicLongHeaderPayload())
	p1.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(p1); len(results) != 0 {
		t.Fatalf("p1: expected no results, got %v", results)
	}

	p2 := buildUDPPacketWithIPs(t, two, one, 64, 443, 443, quicLongHeaderPayload())
	p2.Metadata().Timestamp = baseTime.Add(20 * time.Millisecond)
	if results, _ := fp.ProcessPacket(p2); len(results) != 0 {
		t.Fatalf("p2: expected no results, got %v", results)
	}
}

// TestJA4LHalvesTheServerLatencyOfBadcurveballPcap holds the rounding rule of part a.
// `docs/specs/foxio/JA4L.md` R6 states that each FoxIO implementation divides by 2 and
// truncates.
//
// The test builds the handshake of `badcurveball.pcap` stream 0 rather than reads the
// capture. That handshake spans 1563 microseconds and carries the server TTL 238.
// The FoxIO per-stream vector holds `JA4L-S` of `781_238`, and 1563 / 2 truncates to 781.
// A rounded half gives 782, so this handshake separates the two rounding rules.
// Issue #166 holds the reading.
func TestJA4LHalvesTheServerLatencyOfBadcurveballPcap(t *testing.T) {
	plan := ja4lPlan{
		ServerTTL: 238,
		SynAck:    1563 * time.Microsecond,
		Ack:       (1563 + 4355) * time.Microsecond,
		D:         (1563 + 4355) * time.Microsecond,
		E:         (1563 + 4355) * time.Microsecond,
		F:         (1563 + 4355) * time.Microsecond,
	}

	results := playJA4L(t, NewJA4L(), plan)["F"]
	if len(results) != 2 {
		t.Fatalf("frame F: expected 2 results, got %d", len(results))
	}

	if !strings.HasPrefix(results[0].Fingerprint, "JA4L-S=781_238_") {
		t.Errorf("Fingerprint = %q, want the prefix %q", results[0].Fingerprint, "JA4L-S=781_238_")
	}
}

// TestJA4LHalvesTheClientLatency holds the same rule on the client value.
// `docs/specs/foxio/JA4L.md` R7 states that part a of a TCP connection measures the ACK
// against the SYN-ACK. The time here is 4355 microseconds, which truncates to 2177.
// Issue #166 holds the reading.
func TestJA4LHalvesTheClientLatency(t *testing.T) {
	plan := ja4lPlan{
		ServerTTL: 238,
		SynAck:    1563 * time.Microsecond,
		Ack:       (1563 + 4355) * time.Microsecond,
		D:         (1563 + 4355) * time.Microsecond,
		E:         (1563 + 4355) * time.Microsecond,
		F:         (1563 + 4355) * time.Microsecond,
	}

	results := playJA4L(t, NewJA4L(), plan)["F"]
	if len(results) != 2 {
		t.Fatalf("frame F: expected 2 results, got %d", len(results))
	}

	if !strings.HasPrefix(results[1].Fingerprint, "JA4L-C=2177_64_") {
		t.Errorf("Fingerprint = %q, want the prefix %q", results[1].Fingerprint, "JA4L-C=2177_64_")
	}
}

// buildTCPStreamPacket builds one TCP packet with explicit sequence numbers and a payload.
// The client measurement point reads the relative sequence number, the relative
// acknowledgment number and the payload, so a test of that rule states all three.
// The function reads the address family from srcIP.
func buildTCPStreamPacket(
	t testing.TB,
	srcIP, dstIP net.IP,
	ttl uint8,
	srcPort, dstPort uint16,
	syn, ack bool,
	seq, acknum uint32,
	payload []byte,
) gopacket.Packet {
	t.Helper()

	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		SYN:     syn,
		ACK:     ack,
		Seq:     seq,
		Ack:     acknum,
		Window:  65535,
	}

	eth := &layers.Ethernet{
		SrcMAC: []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC: []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
	}

	var network gopacket.SerializableLayer
	if srcIP.To4() != nil {
		eth.EthernetType = layers.EthernetTypeIPv4
		ip := &layers.IPv4{
			SrcIP:    srcIP,
			DstIP:    dstIP,
			Protocol: layers.IPProtocolTCP,
			Version:  4,
			TTL:      ttl,
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		network = ip
	} else {
		eth.EthernetType = layers.EthernetTypeIPv6
		ip := &layers.IPv6{
			SrcIP:      srcIP,
			DstIP:      dstIP,
			NextHeader: layers.IPProtocolTCP,
			HopLimit:   ttl,
		}
		_ = tcp.SetNetworkLayerForChecksum(ip)
		network = ip
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, network, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatalf("failed to serialize packet: %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// ja4lLastFingerprint returns the fingerprint of the one result the packet gives.
// It fails the test when the packet gives more than one result, because JA4L reports one
// value for one packet.
func ja4lLastFingerprint(t *testing.T, results []FingerprintResult) string {
	t.Helper()

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}

	return results[0].Fingerprint
}

// TestJA4LMovesNoClientPointForAPacketThatAcknowledgesPayload holds the second half of the
// relative number rule. Frame 5 of `badcurveball.pcap` acknowledges the 517 payload bytes of
// the Client Hello, so its relative acknowledgment number is 518 and it moves no point.
// `testdata/foxio-record/reference/python/ja4.py:561` states the rule. Issue #196 holds the reading.
func TestJA4LMovesNoClientPointForAPacketThatAcknowledgesPayload(t *testing.T) {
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
	_, _ = fp.ProcessPacket(ackPkt)

	// The server acknowledges 517 payload bytes, so the relative acknowledgment number
	// reads 518.
	serverAck := buildTCPStreamPacket(t, serverIP, clientIP, 238, 443, 55318, false, true, serverISN+1, clientISN+518, nil)
	serverAck.Metadata().Timestamp = baseTime.Add(21617 * time.Microsecond)
	results, err := fp.ProcessPacket(serverAck)
	if err != nil {
		t.Fatalf("server ACK: unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("server ACK: expected no results, got %v", results)
	}
}

// TestJA4LKeepsTheClientPointOnTheBareACKOfLatestPcapngStream6 holds the rule that the request
// moves no client point.
//
// Stream 6 of `latest.pcapng` sends one complete `GET` request. The frozen record holds
// `JA4L-C` as `32_128`, which is the bare ACK. The request fills point D, so the point of the
// client value stays on the bare ACK. #888 moved the value to frame F, and part a of the client
// value is still `32`.
func TestJA4LKeepsTheClientPointOnTheBareACKOfLatestPcapngStream6(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{172, 16, 225, 48}
	serverIP := net.IP{23, 43, 242, 57}

	const (
		clientISN uint32 = 2970935134
		serverISN uint32 = 3731049676
	)

	send := func(packet gopacket.Packet, at time.Duration) []FingerprintResult {
		packet.Metadata().Timestamp = baseTime.Add(at)
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		return results
	}

	send(buildTCPStreamPacket(t, clientIP, serverIP, 128, 52939, 80, true, false, clientISN, 0, nil), 0)

	if results := send(buildTCPStreamPacket(t, serverIP, clientIP, 57, 80, 52939, true, true, serverISN, clientISN+1, nil),
		7831*time.Microsecond); len(results) != 0 {
		t.Errorf("SYN-ACK: expected no results, got %v", results)
	}

	if results := send(buildTCPStreamPacket(t, clientIP, serverIP, 128, 52939, 80, false, true, clientISN+1, serverISN+1, nil),
		7896*time.Microsecond); len(results) != 0 {
		t.Errorf("bare ACK: expected no results, got %v", results)
	}

	// The request fills point D, and it writes no value.
	request := []byte("GET /roots/dstrootcax3.crl HTTP/1.1\r\nHost: crl.identrust.com\r\n\r\n")
	if results := send(buildTCPStreamPacket(t, clientIP, serverIP, 128, 52939, 80, false, true, clientISN+1, serverISN+1, request),
		8091*time.Microsecond); len(results) != 0 {
		t.Errorf("complete request: expected no results, got %v", results)
	}

	// The response fills point E. A response carries no HTTP item, so it writes no value.
	response := []byte("HTTP/1.1 200 OK\r\n\r\n")
	if results := send(buildTCPStreamPacket(t, serverIP, clientIP, 57, 80, 52939, false, true, serverISN+1,
		clientISN+1+uint32(len(request)), response), 9000*time.Microsecond); len(results) != 0 {
		t.Errorf("response: expected no results, got %v", results)
	}

	// A non-request payload of the client fills point F, and it writes both values.
	results := send(buildTCPStreamPacket(t, clientIP, serverIP, 128, 52939, 80, false, true, clientISN+1+uint32(len(request)),
		serverISN+1+uint32(len(response)), []byte("tail")), 9500*time.Microsecond)
	ja4lWantValues(t, "frame F", results, "JA4L-S=3915_57_454", "JA4L-C=32_128_250")
}

// TestJA4LWritesTheBareACKValueAloneOnHttpEmptyUseragentPcap holds the bare-ACK rule on
// the three request packets of `http-empty-useragent.pcap`.
//
// The client bare ACK fills point C, and neither the server bare ACK of frame 4 nor the request
// line moves it. The request fills point D and writes no value. The maintainer ruled on
// 2026-12-01 UTC in #896 that the point never moves, and #888 moved the value to frame F.
func TestJA4LWritesTheBareACKValueAloneOnHttpEmptyUseragentPcap(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	loopback := net.ParseIP("::1")

	const (
		clientISN uint32 = 2654111798
		serverISN uint32 = 3940423380
	)

	send := func(name string, packet gopacket.Packet, at time.Duration) []FingerprintResult {
		packet.Metadata().Timestamp = baseTime.Add(at)
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}

		return results
	}

	for name, results := range map[string][]FingerprintResult{
		"SYN": send("SYN", buildTCPStreamPacket(t, loopback, loopback, 64, 57722, 9200, true, false, clientISN, 0, nil), 0),
		"SYN-ACK": send("SYN-ACK", buildTCPStreamPacket(t, loopback, loopback, 55, 9200, 57722, true, true,
			serverISN, clientISN+1, nil), 53*time.Microsecond),
		"client bare ACK": send("client bare ACK", buildTCPStreamPacket(t, loopback, loopback, 64, 57722, 9200, false, true,
			clientISN+1, serverISN+1, nil), 63*time.Microsecond),
		// The point sits on the client bare ACK, so this server bare ACK moves nothing.
		"server bare ACK": send("server bare ACK", buildTCPStreamPacket(t, loopback, loopback, 55, 9200, 57722, false, true,
			serverISN+1, clientISN+1, nil), 74*time.Microsecond),
		// The request line fills point D.
		"request line": send("request line", buildTCPStreamPacket(t, loopback, loopback, 64, 57722, 9200, false, true,
			clientISN+1, serverISN+1, []byte("GET / HTTP/1.0\n")), 355780*time.Microsecond),
		// A second client payload packet before any server payload fills no point.
		"header line": send("header line", buildTCPStreamPacket(t, loopback, loopback, 64, 57722, 9200, false, true,
			clientISN+16, serverISN+1, []byte("User-Agent:\n")), 355849*time.Microsecond),
	} {
		if len(results) != 0 {
			t.Errorf("%s: expected no results, got %v", name, ja4lFingerprints(results))
		}
	}

	// The server answers and the client sends once more. Point E and point F fill, and the
	// client value still measures the bare ACK: 10 microseconds halve to 5.
	if results := send("response", buildTCPStreamPacket(t, loopback, loopback, 55, 9200, 57722, false, true,
		serverISN+1, clientISN+28, []byte("HTTP/1.0 200 OK\n")), 356000*time.Microsecond); len(results) != 0 {
		t.Errorf("response: expected no results, got %v", ja4lFingerprints(results))
	}

	results := send("tail", buildTCPStreamPacket(t, loopback, loopback, 64, 57722, 9200, false, true,
		clientISN+28, serverISN+17, []byte("tail")), 356200*time.Microsecond)
	ja4lWantValues(t, "frame F", results, "JA4L-S=26_55_110", "JA4L-C=5_64_100")
}

// TestJA4LMovesNoServerPointForARepeatedSynAck holds the rule that point B never moves.
//
// `testdata/foxio-record/reference/python/common.py:101` names `A` and `B` among the fields that the reference declines to
// update, so a repeated SYN-ACK keeps the first timestamp. A second server value would repeat
// the first, and the reference publishes one server value for one connection.
// `ja4plus/fingerprinters/ja4l.py:456-461` holds the same rule, and the port measured the
// repeat on `ssh2.pcapng` stream 15 in its issue #272.
//
// Every FoxIO reference agrees here, so this is a reading and not a ruling.
//
// The test holds FR-parity-17, FR-parity-18 and FR-parity-23. It builds two SYN-ACK packets,
// and it asserts that the server value measures the first one.
func TestJA4LMovesNoServerPointForARepeatedSynAck(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	const (
		clientISN uint32 = 1000
		serverISN uint32 = 2000
	)

	send := func(packet gopacket.Packet, at time.Duration) []FingerprintResult {
		packet.Metadata().Timestamp = baseTime.Add(at)
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		return results
	}

	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, true, false, clientISN, 0, nil), 0)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 58, 443, 12345, true, true, serverISN, clientISN+1, nil),
		12504*time.Microsecond)

	// The server repeats the SYN-ACK. The packet moves no point, and it reports no value.
	if results := send(buildTCPStreamPacket(t, serverIP, clientIP, 58, 443, 12345, true, true, serverISN, clientISN+1, nil),
		18334*time.Microsecond); len(results) != 0 {
		t.Errorf("repeated SYN-ACK: expected no results, got %v", results)
	}

	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, nil),
		30000*time.Microsecond)

	payload := []byte("bytes")
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, payload),
		30100*time.Microsecond)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 58, 443, 12345, false, true, serverISN+1, clientISN+6, payload),
		30300*time.Microsecond)

	results := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+6, serverISN+6, payload),
		30400*time.Microsecond)
	ja4lWantValues(t, "frame F", results, "JA4L-S=6252_58_100", "JA4L-C=8748_64_50")
}

// TestJA4LMovesNoClientPointWhenTheCaptureHoldsNoSYN holds the guard that a relative number
// needs. `testdata/foxio-record/reference/python/ja4.py:561` reads the relative sequence number that
// the dissector counts from the initial sequence number of each endpoint. A capture that
// holds no SYN for one endpoint reaches no relative number, so it reaches no client point.
// Issue #196 holds the reading.
func TestJA4LMovesNoClientPointWhenTheCaptureHoldsNoSYN(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	const serverISN uint32 = 1253214926

	// The capture starts at the SYN-ACK, so the initial sequence number of the client is
	// unknown.
	synAckPkt := buildTCPStreamPacket(t, serverIP, clientIP, 64, 443, 12345, true, true, serverISN, 99, nil)
	synAckPkt.Metadata().Timestamp = baseTime
	_, _ = fp.ProcessPacket(synAckPkt)

	ackPkt := buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, 100, serverISN+1, nil)
	ackPkt.Metadata().Timestamp = baseTime.Add(100 * time.Microsecond)
	results, err := fp.ProcessPacket(ackPkt)
	if err != nil {
		t.Fatalf("bare ACK: unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("bare ACK: expected no results, got %v", results)
	}
}

// TestJA4LWritesThreePartsOnATCPConnectionInGeneve holds the TCP half of ruling #888.
//
// The `tcpdump-geneve.pcap` frame 13 per-packet vector holds `ja4.ja4l` as `93_64_124` and
// `ja4.ja4ls` as `24_64_380`. The third number of each one is the Wireshark part c, which
// `docs/specs/foxio/JA4L.md` R24 names as the numerator of `ja4.ja4l_delta`. The vector
// holds that delta as `1.3`, and `124 / 93` reads `1.3`. #127 declined part c until the
// maintainer ruled on 2026-12-01 UTC in #888 that this library follows the dissector. This test
// builds the packets that reach those two values, so it fails when a repair drops part c.
// Port issue #225 holds the other half of #127, and Crank-Git/ja4plus#826 holds the other
// half of #888.
//
// The test holds FR-parity-19. TestJA4LWritesNoTCPLiteralOnAConnectionWithoutHTTP holds
// FR-parity-21.
func TestJA4LWritesThreePartsOnATCPConnectionInGeneve(t *testing.T) {
	plan := ja4lPlan{
		ServerTTL:  64,
		ClientPort: 50000,
		SynAck:     48 * time.Microsecond,
		Ack:        234 * time.Microsecond,
		D:          300 * time.Microsecond,
		E:          1060 * time.Microsecond,
		F:          1308 * time.Microsecond,
	}

	results := playJA4L(t, NewJA4L(), plan)

	for _, name := range []string{"SYN", "SYN-ACK", "ACK", "D", "E"} {
		if len(results[name]) != 0 {
			t.Errorf("%s: expected no results, got %v", name, ja4lFingerprints(results[name]))
		}
	}

	ja4lWantValues(t, "frame F", results["F"], "JA4L-S=24_64_380", "JA4L-C=93_64_124")
}

// TestJA4LWritesThreePartsOnAQUICConnectionInSsh2Pcapng holds the ruling of issue #197.
// A JA4L value of a QUIC connection carries the marker `quic` as the third part.
//
// The `ssh2.pcapng` frame 1147 per-packet vector holds `ja4.ja4l` as `169_128_quic` and
// `ja4.ja4ls` as `5389_57_quic`. This test builds the four measurement points that reach
// those two values, so it names the capture and the two methods that FR-gaps-2 requires.
// The client time-to-live is 128 and the server time-to-live is 57, which separates the
// two values.
//
// `ja4plus/fingerprinters/ja4l.py:62` defines `QUIC_MARKER = "quic"`, and the port writes
// three parts at `:549` and at `:602`. Port issue #225 holds the other half.
//
// The test holds FR-parity-20, FR-parity-24 and FR-ja4ls-4.
func TestJA4LWritesThreePartsOnAQUICConnectionInSsh2Pcapng(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2023, 7, 6, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	// Point A. The client Initial packet starts the server measurement.
	a := buildUDPPacketWithIPs(t, clientIP, serverIP, 128, 50000, 443, quicLongHeaderPayload())
	a.Metadata().Timestamp = baseTime
	if results, _ := fp.ProcessPacket(a); len(results) != 0 {
		t.Fatalf("A: expected no results, got %v", results)
	}

	// Point B. The server Initial packet fills the server point, and 10778 microseconds
	// halve to the 5389 that the vector holds. The point D frame carries that value, and
	// issue #447 holds the frame.
	b := buildUDPPacketWithIPs(t, serverIP, clientIP, 57, 443, 50000, quicLongHeaderPayload())
	b.Metadata().Timestamp = baseTime.Add(10778 * time.Microsecond)
	serverResults, err := fp.ProcessPacket(b)
	if err != nil {
		t.Fatalf("B: %v", err)
	}
	if len(serverResults) != 0 {
		t.Fatalf("B: expected no results, got %v", serverResults)
	}

	// Point C. The server Handshake packet fills the point, and it completes no value.
	c := buildUDPPacketWithIPs(t, serverIP, clientIP, 57, 443, 50000, quicHandshakePayload())
	c.Metadata().Timestamp = baseTime.Add(20000 * time.Microsecond)
	if results, _ := fp.ProcessPacket(c); len(results) != 0 {
		t.Fatalf("C: expected no results, got %v", results)
	}

	// Point D. The client Handshake packet completes the client value, and 338 microseconds
	// halve to the 169 that the vector holds.
	d := buildUDPPacketWithIPs(t, clientIP, serverIP, 128, 50000, 443, quicHandshakePayload())
	d.Metadata().Timestamp = baseTime.Add(20338 * time.Microsecond)
	clientResults, err := fp.ProcessPacket(d)
	if err != nil {
		t.Fatalf("D: %v", err)
	}
	if len(clientResults) != 2 {
		t.Fatalf("D: expected two results, got %v", clientResults)
	}
	if clientResults[0].Fingerprint != "JA4L-S=5389_57_quic" {
		t.Errorf("D: Fingerprint = %q, want %q", clientResults[0].Fingerprint, "JA4L-S=5389_57_quic")
	}
	if clientResults[1].Fingerprint != "JA4L-C=169_128_quic" {
		t.Errorf("D: Fingerprint = %q, want %q", clientResults[1].Fingerprint, "JA4L-C=169_128_quic")
	}
}

// TestJA4LTimesASecondConnectionOnOneGroupingKeyFromItsOwnPoints holds the restart rule of the
// reference on a grouping key that two connections reach.
//
// A SYN that carries an initial sequence number the connection does not hold opens another
// connection on the same endpoints. `ja4plus/fingerprinters/ja4l.py:433-437` holds the test.
// `ja4plus/fingerprinters/ja4l.py:406-417` clears the state.
//
// The corpus holds no capture that reaches one grouping key twice, so this test builds the
// separating packet sequence. Issue #211 holds the reading, and port issue #272 holds the guard
// that makes the second value stale without the restart.
func TestJA4LTimesASecondConnectionOnOneGroupingKeyFromItsOwnPoints(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	const (
		firstClientISN  uint32 = 1000
		firstServerISN  uint32 = 5000
		secondClientISN uint32 = 900000
		secondServerISN uint32 = 700000
	)

	// connection plays one connection from the offset `start`, and it returns the results of
	// the last packet. The payload packets are one byte each.
	connection := func(start time.Duration, clientISN, serverISN uint32, synAck, ack time.Duration) []FingerprintResult {
		send := func(packet gopacket.Packet, at time.Duration) []FingerprintResult {
			packet.Metadata().Timestamp = baseTime.Add(start + at)
			results, err := fp.ProcessPacket(packet)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			return results
		}

		one := []byte("x")

		send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, true, false, clientISN, 0, nil), 0)
		send(buildTCPStreamPacket(t, serverIP, clientIP, 64, 443, 12345, true, true, serverISN, clientISN+1, nil), synAck)
		send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, nil), ack)
		send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, one), ack+10*time.Millisecond)
		send(buildTCPStreamPacket(t, serverIP, clientIP, 64, 443, 12345, false, true, serverISN+1, clientISN+2, one), ack+20*time.Millisecond)

		return send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+2, serverISN+2, one), ack+30*time.Millisecond)
	}

	// The first connection completes, and it reports both values.
	ja4lWantValues(t, "first connection", connection(0, firstClientISN, firstServerISN, 100*time.Millisecond, 200*time.Millisecond),
		"JA4L-S=50000_64_5000", "JA4L-C=50000_64_5000")

	// The second connection reuses the grouping key 10 seconds later, and no caller calls
	// CleanupConnection between the two. Without the restart the point B guard keeps the first
	// timestamp, and the client value measures the first SYN-ACK and grows with the age of the
	// state.
	ja4lWantValues(t, "second connection",
		connection(10*time.Second, secondClientISN, secondServerISN, 150*time.Millisecond, 320*time.Millisecond),
		"JA4L-S=75000_64_5000", "JA4L-C=85000_64_5000")
}

// TestJA4LKeepsPointAWhenARepeatedSYNCarriesTheSameInitialSequenceNumber holds the point A
// guard against the restart rule.
//
// A retransmitted SYN carries the initial sequence number the connection already holds, so it
// opens no second connection. `ja4plus/fingerprinters/ja4l.py:435` tests the sequence number
// before it restarts, and `testdata/foxio-record/reference/python/common.py:101` names `A` among the fields that the reference
// declines to update. Issue #211 holds the reading, and issue #196 measured the guard on
// `ssh2.pcapng` stream 15.
func TestJA4LKeepsPointAWhenARepeatedSYNCarriesTheSameInitialSequenceNumber(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	const (
		clientISN uint32 = 1000
		serverISN uint32 = 5000
	)

	send := func(packet gopacket.Packet, at time.Duration) []FingerprintResult {
		packet.Metadata().Timestamp = baseTime.Add(at)
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		return results
	}

	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, true, false, clientISN, 0, nil), 0)
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, true, false, clientISN, 0, nil), 40*time.Millisecond)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 64, 443, 12345, true, true, serverISN, clientISN+1, nil), 100*time.Millisecond)
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, nil), 150*time.Millisecond)

	one := []byte("x")
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, one), 160*time.Millisecond)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 64, 443, 12345, false, true, serverISN+1, clientISN+2, one), 170*time.Millisecond)
	results := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+2, serverISN+2, one), 180*time.Millisecond)

	// The server value measures the first SYN. A restart at the repeated SYN would measure the
	// repeated SYN, and part a would read 30000.
	ja4lWantValues(t, "frame F", results, "JA4L-S=50000_64_5000", "JA4L-C=25000_64_5000")
}

// TestJA4LHoldsOneClientValueForOneConnection holds FR-parity-16.
//
// The connection holds one client measurement point, and it writes one client value. A later
// packet of the same shape writes no second value. The maintainer ruled on 2026-12-01 UTC in
// #896 that the point never moves, and that ruling reverses #196. The conformance harness
// still compares the last emission, which #196 ruled, and that emission is now the only one.
//
// Port issue #272 holds the other half of FR-parity-16.
func TestJA4LHoldsOneClientValueForOneConnection(t *testing.T) {
	fp := NewJA4L()

	results := playJA4L(t, fp, ja4lStandardPlan())
	if len(results["F"]) != 2 {
		t.Fatalf("frame F: expected the server value and the client value, got %v", ja4lFingerprints(results["F"]))
	}

	// A later packet of the client writes no second value. Point F holds a time already.
	later := buildTCPStreamPacket(t, net.IP{192, 168, 1, 1}, net.IP{10, 0, 0, 1}, 64, 12345, 443, false, true,
		ja4lClientISN+1+24, ja4lServerISN+1+19, []byte("more"))
	later.Metadata().Timestamp = time.Date(2024, 1, 1, 0, 0, 1, 0, time.UTC)

	got, err := fp.ProcessPacket(later)
	if err != nil {
		t.Fatalf("later packet: unexpected error: %v", err)
	}

	if len(got) != 0 {
		t.Fatalf("later packet: expected no results, got %v", ja4lFingerprints(got))
	}

	// The connection holds one client point, so the state map holds one entry for `C`.
	conn, held := fp.connections["tcp_10.0.0.1:443_192.168.1.1:12345"]
	if !held {
		t.Fatalf("the fingerprinter holds no connection, and it holds %v", fp.connections)
	}

	if _, held := conn.timestamps["C"]; !held {
		t.Errorf("the connection holds no client point, and it holds %v", conn.timestamps)
	}
}

// TestJA4LWritesNoTCPLiteralOnAConnectionWithoutHTTP holds FR-parity-21.
//
// `docs/specs/foxio/JA4L.md` R30 records that Wireshark writes the format `"%d_%d_tcp"` for a
// packet that carries the HTTP item. Ruling #888 follows the dissector, and the literal
// belongs to that case alone. A TCP connection that carries no HTTP request writes a
// latency as the third part, and a QUIC connection writes the marker `quic`. This test reads
// the two together, so it fails when a repair writes the literal `tcp` on either one.
// Port issue #225 holds the other half.
func TestJA4LWritesNoTCPLiteralOnAConnectionWithoutHTTP(t *testing.T) {
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	tcpValues := ja4lFingerprints(playJA4L(t, NewJA4L(), ja4lStandardPlan())["F"])
	if len(tcpValues) != 2 {
		t.Fatalf("the TCP connection reports %d values, and it must report the server value and the client value: %v",
			len(tcpValues), tcpValues)
	}

	pointA := buildUDPPacketWithIPs(t, clientIP, serverIP, 128, 50000, 443, quicLongHeaderPayload())
	pointA.Metadata().Timestamp = baseTime
	pointB := buildUDPPacketWithIPs(t, serverIP, clientIP, 57, 443, 50000, quicLongHeaderPayload())
	pointB.Metadata().Timestamp = baseTime.Add(10778 * time.Microsecond)
	pointC := buildUDPPacketWithIPs(t, serverIP, clientIP, 57, 443, 50000, quicHandshakePayload())
	pointC.Metadata().Timestamp = baseTime.Add(20000 * time.Microsecond)
	pointD := buildUDPPacketWithIPs(t, clientIP, serverIP, 128, 50000, 443, quicHandshakePayload())
	pointD.Metadata().Timestamp = baseTime.Add(20338 * time.Microsecond)

	quicValues := ja4lCollectValues(t, NewJA4L(), pointA, pointB, pointC, pointD)
	if len(quicValues) != 2 {
		t.Fatalf("the QUIC connection reports %d values, and it must report the server value and the client value: %v",
			len(quicValues), quicValues)
	}

	for _, value := range tcpValues {
		if strings.Contains(value, "tcp") {
			t.Errorf("the value %q holds the literal tcp on a connection without HTTP", value)
		}
	}

	for _, value := range quicValues {
		if !strings.HasSuffix(value, "_quic") {
			t.Errorf("the value %q does not end with the marker quic", value)
		}
	}
}

// TestTheRegisterHoldsAJA4LDeclineForEveryFileThatPublishesNoJA4LKey holds the maintainer's
// ruling of 2026-08-13 on #361, and it reverses the guard that #52 wrote on 2026-08-12.
//
// #52 held that the register could hold no such decline. The harness dropped a value whose
// vector file names no key for its method. No comparison reached the key, and
// `conformanceCheckOrphans` failed the run for the entry. That doc comment named #361 as the
// reversal path, and this is that reversal.
//
// The harness now compares the value and reports it as an uncovered value, which is neither a
// match nor a deviation. `conformance_test.go` holds `conformanceSplitUncovered`, and
// the register therefore holds one decline for each such comparison.
//
// The port declines the same values. `Crank-Git/ja4plus` holds five rows in
// `tests/foxio_deviations.json` at the tag `v1.1.0`, on lines 2, 8, 452, 458 and 674. Each row
// carries `"issue": 272`, `"decided": true` and `"capability": false`, and the port's issue
// #272 decided them on 2026-08-08. **The port names a capture and a method in one key.** This
// repository names a capture, a stream and a method, so one port row covers more than one
// entry here.
//
// The two libraries now agree on the bookkeeping as well as on the observable behavior.
//
// The mechanism is not specific to JA4L. `testdata/foxio-record/python/socks4-https.pcap.json`
// publishes no JA4X key, and issue #57 owns FR-parity-50 and the JA4X entries.
func TestTheRegisterHoldsAJA4LDeclineForEveryFileThatPublishesNoJA4LKey(t *testing.T) {
	// The three reference files that publish no JA4L key. `testdata/foxio-record/reference/python/ja4.py:331` runs
	// `delete_keys(['JA4L-S', 'JA4L-C'], final)` when the run names another method, so the
	// method filter removed the key from each file.
	captures := []string{"CVE-2018-6794.pcap", "https-connect.pcap", "tls-handshake.pcapng"}

	// A decline records a value the library produces, so a capture where the library
	// produces no JA4L value needs none. `tls-handshake.pcapng` holds QUIC Initial packets
	// alone, so no connection of it fills point C or point D, and issue #447 moved the
	// server emission to the point D frame. Issue #447 therefore removed the 20 entries of
	// that capture, and the run now reaches no JA4L comparison for it. `CVE-2018-6794.pcap`
	// holds no bare ACK that fills point C, so #888 moved the value to a frame that the
	// capture never reaches, and the #361 declines of that capture left the register.
	declineCaptures := []string{"https-connect.pcap"}

	declines := make(map[string]int, len(captures))

	for _, entry := range readDeviationRegister(t) {
		if entry.Ruling != "#361" {
			continue
		}

		capture, rest, held := strings.Cut(entry.Key, "/")
		if !held {
			t.Errorf("the entry %q names no stream and no method", entry.Key)

			continue
		}

		method := rest
		if _, tail, cut := strings.Cut(rest, "/"); cut {
			method = tail
		}

		// Both the `JA4L` spelling and the `JA4L-C` spelling start with `JA4L`.
		if !strings.HasPrefix(method, "JA4L") {
			t.Errorf("the entry %q names the method %q, and #361 declines a JA4L value alone", entry.Key, method)

			continue
		}

		if !slices.Contains(captures, capture) {
			t.Errorf("the entry %q names the capture %q, and that file publishes a JA4L key", entry.Key, capture)

			continue
		}

		declines[capture]++
	}

	for _, capture := range declineCaptures {
		if declines[capture] == 0 {
			t.Errorf("the register holds no #361 decline for %s, and the library produces a JA4L value for it", capture)
		}
	}

	if declines["tls-handshake.pcapng"] != 0 {
		t.Errorf("the register holds %d #361 declines for tls-handshake.pcapng, and the library produces no JA4L value for it",
			declines["tls-handshake.pcapng"])
	}
}

// ja4lCollectValues returns the fingerprint of every result that the packets report, in
// packet order. It fails the test when a packet reports an error.
func ja4lCollectValues(t *testing.T, fp *JA4LFingerprinter, packets ...gopacket.Packet) []string {
	t.Helper()

	var values []string

	for index, packet := range packets {
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("packet %d: unexpected error: %v", index, err)
		}

		for _, result := range results {
			values = append(values, result.Fingerprint)
		}
	}

	return values
}

// TestJA4LReportsNoServerValueOnAReorderedCapture records what this library does today when
// a capture delivers the SYN-ACK before the SYN. It builds the packet sequence that separates
// the two packet orders, because no FoxIO vector reaches it.
//
// This test asserts the present behavior, and it states no rule. Issue #212 holds an open
// question that only the maintainer settles, so this test fails when a repair lands without
// that ruling. `.claude/rules/rulings.md` names the stop condition, because the three FoxIO
// reference implementations disagree on a reordered capture.
//
// The three references at the commit in `testdata/foxio.pin` behave as follows.
// `wireshark/source/packet-ja4.c:1368` measures `timestamp_B` against `timestamp_A` and
// reports the value on a later application packet. `testdata/foxio-record/reference/python/ja4.py:165` reads
// `if 'B' in conn and 'A' in conn` and reports the value on the bare ACK at
// `testdata/foxio-record/reference/python/ja4.py:563`. `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:151-156` returns before it assigns `ja4l_s` when
// the interval is below zero, and `zeek/scripts/fingerprints/ja4l/main.zeek:7` states
// `# NOTE: JA4L can not work when traffic is out of order`.
//
// The Python port at `Crank-Git/ja4plus` reports the value on the SYN, at
// `ja4plus/fingerprinters/ja4l.py:442-449`. No FoxIO reference reports it there.
func TestJA4LReportsNoServerValueOnAReorderedCapture(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	const (
		clientISN uint32 = 1000
		serverISN uint32 = 2000
	)

	// The capture delivers the SYN-ACK first. The connection holds point B alone, so this
	// packet reports no value.
	synAckPkt := buildTCPStreamPacket(t, serverIP, clientIP, 58, 443, 12345, true, true, serverISN, clientISN+1, nil)
	synAckPkt.Metadata().Timestamp = baseTime.Add(12504 * time.Microsecond)
	results, err := fp.ProcessPacket(synAckPkt)
	if err != nil {
		t.Fatalf("SYN-ACK: unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("SYN-ACK: expected no results, got %v", results)
	}

	// The capture delivers the SYN second, and it carries the earlier timestamp. The packet
	// fills point A, and the connection now holds both server points. This library reports no
	// value here today.
	synPkt := buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, true, false, clientISN, 0, nil)
	synPkt.Metadata().Timestamp = baseTime
	results, err = fp.ProcessPacket(synPkt)
	if err != nil {
		t.Fatalf("SYN: unexpected error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("SYN: expected no results, got %v", results)
	}
}

// TestJA4LReportsBothValuesOnFrameFOfAReorderedCapture records the effect of #888 on the
// gap that issue #212 measured against `testdata/foxio-record/reference/python/ja4.py`.
//
// `testdata/foxio-record/reference/python/ja4.py:563` calls `calculate_ja4_latency` on the bare ACK, and
// `testdata/foxio-record/reference/python/ja4.py:165-168` reports JA4L-S there whenever the connection holds both server
// points. The dissector reports both values on frame F, so a reordered capture that holds the
// SYN, the SYN-ACK and the three payload packets reaches both of them there.
//
// This test asserts the present behavior, and it states no rule. Issue #212 holds the open
// question.
func TestJA4LReportsBothValuesOnFrameFOfAReorderedCapture(t *testing.T) {
	fp := NewJA4L()
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	clientIP := net.IP{192, 168, 1, 1}
	serverIP := net.IP{10, 0, 0, 1}

	const (
		clientISN uint32 = 1000
		serverISN uint32 = 2000
	)

	send := func(packet gopacket.Packet, at time.Duration) []FingerprintResult {
		packet.Metadata().Timestamp = baseTime.Add(at)
		results, err := fp.ProcessPacket(packet)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		return results
	}

	send(buildTCPStreamPacket(t, serverIP, clientIP, 58, 443, 12345, true, true, serverISN, clientISN+1, nil), 12504*time.Microsecond)
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, true, false, clientISN, 0, nil), 0)

	// The bare ACK completes the handshake, and it reports no value.
	if results := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, nil),
		24000*time.Microsecond); len(results) != 0 {
		t.Errorf("bare ACK: expected no results, got %v", ja4lFingerprints(results))
	}

	one := []byte("x")
	send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+1, serverISN+1, one), 24100*time.Microsecond)
	send(buildTCPStreamPacket(t, serverIP, clientIP, 58, 443, 12345, false, true, serverISN+1, clientISN+2, one), 24300*time.Microsecond)
	results := send(buildTCPStreamPacket(t, clientIP, serverIP, 64, 12345, 443, false, true, clientISN+2, serverISN+2, one), 24700*time.Microsecond)

	ja4lWantValues(t, "frame F", results, "JA4L-S=6252_58_100", "JA4L-C=5748_64_200")
}

// The tests of this file hold part a of a JA4L value for an interval below 2 microseconds.
// Issue #809 removed a floor of 1 that no FoxIO source states.
//
// Each FoxIO implementation at commit `16b96d95c220762cf658f67d678cda2aac95c81e` writes 0 for
// an interval of 1 microsecond.
//
//   - `testdata/foxio-record/reference/python/common.py:184` returns `(dt2 - dt1) // timedelta(microseconds=2)`.
//   - `testdata/foxio-record/reference/rust/ja4/src/time/tcp.rs:179` divides the interval by 2, and `:180` holds the comment
//     `// 0 if the difference == 1`.
//   - `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1354` writes `latency.nsecs / 2 / 1000`.
//   - `zeek/scripts/fingerprints/ja4l/main.zeek:133` writes `double_to_count(dt)` of the
//     halved interval.
//
// The port writes `int((end - start) / LATENCY_DIVISOR)` at
// `ja4plus/fingerprinters/ja4l.py:422` of tag `v1.3.0`, with no floor.

// The two hosts and the two initial sequence numbers serve every connection of this file.
var (
	ja4lSubMicrosecondClient = net.IP{192, 168, 1, 1}
	ja4lSubMicrosecondServer = net.IP{10, 0, 0, 1}
)

const (
	ja4lSubMicrosecondClientISN uint32 = 1000
	ja4lSubMicrosecondServerISN uint32 = 2000
)

// ja4lHandshake plays one connection with the three offsets for the SYN, the SYN-ACK and the
// bare ACK, and it returns the two results of frame F. The three payload packets follow the
// bare ACK by 1, 2 and 3 microseconds, so no later interval moves the value of part a.
func ja4lHandshake(t *testing.T, syn, synAck, ack time.Duration) (server, client []FingerprintResult) {
	t.Helper()

	plan := ja4lPlan{
		ClientTTL: 64,
		ServerTTL: 58,
		Syn:       syn,
		SynAck:    synAck,
		Ack:       ack,
		D:         ack + time.Microsecond,
		E:         ack + 2*time.Microsecond,
		F:         ack + 3*time.Microsecond,
	}

	results := playJA4L(t, NewJA4L(), plan)["F"]
	if len(results) != 2 {
		t.Fatalf("frame F: expected the server value and the client value, got %v", ja4lFingerprints(results))
	}

	return results[:1], results[1:]
}

func TestJA4LWritesZeroForAServerIntervalOfOneMicrosecond(t *testing.T) {
	server, _ := ja4lHandshake(t, 0, time.Microsecond, 100*time.Microsecond)

	if got, want := ja4lLastFingerprint(t, server), "JA4L-S=0_58_0"; got != want {
		t.Errorf("SYN-ACK: Fingerprint = %q, want %q", got, want)
	}
}

func TestJA4LWritesZeroForAClientIntervalOfOneMicrosecond(t *testing.T) {
	_, client := ja4lHandshake(t, 0, 100*time.Microsecond, 101*time.Microsecond)

	if got, want := ja4lLastFingerprint(t, client), "JA4L-C=0_64_0"; got != want {
		t.Errorf("bare ACK: Fingerprint = %q, want %q", got, want)
	}
}

// TestJA4LWritesOneForANegativeInterval holds the present value of an interval below zero.
//
// This test asserts the present behavior, and it states no rule. Issue #253 records that the
// FoxIO implementations disagree on an interval below zero. Issue #809 removed the floor for an interval of 0 or 1 microsecond, and it kept
// this value. A change to it waits for a ruling.
func TestJA4LWritesOneForANegativeInterval(t *testing.T) {
	cases := []struct {
		name                   string
		syn, synAck, ack       time.Duration
		wantServer, wantClient string
	}{
		{
			name:       "the SYN-ACK carries a timestamp before the SYN",
			syn:        50 * time.Microsecond,
			synAck:     0,
			ack:        100 * time.Microsecond,
			wantServer: "JA4L-S=1_58_0",
			wantClient: "JA4L-C=50_64_0",
		},
		{
			name:       "the bare ACK carries a timestamp before the SYN-ACK",
			syn:        0,
			synAck:     100 * time.Microsecond,
			ack:        50 * time.Microsecond,
			wantServer: "JA4L-S=50_58_0",
			wantClient: "JA4L-C=1_64_0",
		},
		{
			name:       "the bare ACK carries a timestamp 1 microsecond before the SYN-ACK",
			syn:        0,
			synAck:     100 * time.Microsecond,
			ack:        99 * time.Microsecond,
			wantServer: "JA4L-S=50_58_0",
			wantClient: "JA4L-C=1_64_0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, client := ja4lHandshake(t, tc.syn, tc.synAck, tc.ack)

			if got := ja4lLastFingerprint(t, server); got != tc.wantServer {
				t.Errorf("SYN-ACK: Fingerprint = %q, want %q", got, tc.wantServer)
			}
			if got := ja4lLastFingerprint(t, client); got != tc.wantClient {
				t.Errorf("bare ACK: Fingerprint = %q, want %q", got, tc.wantClient)
			}
		})
	}
}
