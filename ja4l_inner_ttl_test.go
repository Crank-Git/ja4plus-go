package ja4plus

import (
	"net"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// buildVXLANTCPPacketWithTTLs returns one VXLAN packet that carries a TCP packet. The outer
// layer carries outerTTL, and the inner layer carries innerTTL.
func buildVXLANTCPPacketWithTTLs(t *testing.T, fromClient, syn, ack bool, outerTTL, innerTTL uint8) gopacket.Packet {
	t.Helper()

	srcIP, dstIP := tunnelInnerSrcIP, tunnelInnerDstIP
	srcPort, dstPort := layers.TCPPort(tunnelInnerSrcPort), layers.TCPPort(tunnelInnerDstPort)
	if !fromClient {
		srcIP, dstIP = dstIP, srcIP
		srcPort, dstPort = dstPort, srcPort
	}

	outerEth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	outerIP := &layers.IPv4{
		SrcIP: net.ParseIP(tunnelOuterSrcIP), DstIP: net.ParseIP(tunnelOuterDstIP),
		Protocol: layers.IPProtocolUDP, Version: 4, TTL: outerTTL,
	}
	outerUDP := &layers.UDP{SrcPort: vxlanUDPPort, DstPort: vxlanUDPPort}
	if err := outerUDP.SetNetworkLayerForChecksum(outerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum returns the error %v", err)
	}
	innerEth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 3},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 4},
		EthernetType: layers.EthernetTypeIPv4,
	}
	innerIP := &layers.IPv4{
		SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP),
		Protocol: layers.IPProtocolTCP, Version: 4, TTL: innerTTL,
	}
	seq, ackNumber := handshakeSequenceNumbers(syn, ack)
	innerTCP := &layers.TCP{
		SrcPort: srcPort, DstPort: dstPort, SYN: syn, ACK: ack,
		Seq: seq, Ack: ackNumber, Window: 64240,
	}
	if err := innerTCP.SetNetworkLayerForChecksum(innerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum returns the error %v", err)
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	err := gopacket.SerializeLayers(buf, opts, outerEth, outerIP, outerUDP,
		&layers.VXLAN{ValidIDFlag: true, VNI: 100}, innerEth, innerIP, innerTCP)
	if err != nil {
		t.Fatalf("SerializeLayers returns the error %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// JA4L writes the time-to-live of the innermost IP layer on a tunneled TCP connection.
//
// The outer layer carries a time-to-live of 200, and the inner layer carries 60 for the
// server and 50 for the client. The Zeek baseline `tests.ja4-conn-geneve` at FoxIO
// `aaf21130` holds `125000_60` and `62500_50` for the same shape. Issue #873 holds the
// ruling of 2026-11-30 UTC, and Crank-Git/ja4plus#813 holds the other half.
func TestJA4LWritesTheInnerTimeToLiveOfATunneledTCPConnection(t *testing.T) {
	fp := NewJA4L()
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	syn := buildVXLANTCPPacketWithTTLs(t, true, true, false, 200, 50)
	syn.Metadata().Timestamp = base
	if results, _ := fp.ProcessPacket(syn); len(results) != 0 {
		t.Fatalf("SYN: expected no results, got %v", results)
	}

	synAck := buildVXLANTCPPacketWithTTLs(t, false, true, true, 200, 60)
	synAck.Metadata().Timestamp = base.Add(250 * time.Millisecond)
	results, err := fp.ProcessPacket(synAck)
	if err != nil || len(results) != 1 {
		t.Fatalf("SYN-ACK: got %v and %v, want one result", results, err)
	}
	if results[0].Fingerprint != "JA4L-S=125000_60" {
		t.Errorf("SYN-ACK: Fingerprint = %q, want %q", results[0].Fingerprint, "JA4L-S=125000_60")
	}

	ack := buildVXLANTCPPacketWithTTLs(t, true, false, true, 200, 50)
	ack.Metadata().Timestamp = base.Add(375 * time.Millisecond)
	results, err = fp.ProcessPacket(ack)
	if err != nil || len(results) != 1 {
		t.Fatalf("ACK: got %v and %v, want one result", results, err)
	}
	if results[0].Fingerprint != "JA4L-C=62500_50" {
		t.Errorf("ACK: Fingerprint = %q, want %q", results[0].Fingerprint, "JA4L-C=62500_50")
	}
}

// JA4L writes the time-to-live of the innermost IP layer on a tunneled QUIC flow.
// The QUIC branch reads the TTL at the same call as the TCP branch.
func TestJA4LWritesTheInnerTimeToLiveOfATunneledQUICFlow(t *testing.T) {
	fp := NewJA4L()
	base := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

	// Point A fills the client TTL from the inner layer, and point B fills the server TTL.
	a := buildVXLANQUICPacketTTL(t, true, 200, 50, quicLongHeaderPayload())
	a.Metadata().Timestamp = base
	if _, err := fp.ProcessPacket(a); err != nil {
		t.Fatalf("A: %v", err)
	}
	b := buildVXLANQUICPacketTTL(t, false, 200, 60, quicLongHeaderPayload())
	b.Metadata().Timestamp = base.Add(10 * time.Millisecond)
	if _, err := fp.ProcessPacket(b); err != nil {
		t.Fatalf("B: %v", err)
	}

	for _, conn := range fp.connections {
		if conn.ttls["client"] != 50 || conn.ttls["server"] != 60 {
			t.Errorf("QUIC TTLs = %d client and %d server, want 50 and 60",
				conn.ttls["client"], conn.ttls["server"])
		}
	}
}

// buildVXLANQUICPacketTTL returns one VXLAN packet that carries a UDP payload from the
// client or from the server, with distinct outer and inner time-to-live values.
func buildVXLANQUICPacketTTL(t *testing.T, fromClient bool, outerTTL, innerTTL uint8, payload []byte) gopacket.Packet {
	t.Helper()

	srcIP, dstIP := tunnelInnerSrcIP, tunnelInnerDstIP
	srcPort, dstPort := layers.UDPPort(tunnelInnerSrcPort), layers.UDPPort(tunnelInnerDstPort)
	if !fromClient {
		srcIP, dstIP = dstIP, srcIP
		srcPort, dstPort = dstPort, srcPort
	}

	outerEth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	outerIP := &layers.IPv4{
		SrcIP: net.ParseIP(tunnelOuterSrcIP), DstIP: net.ParseIP(tunnelOuterDstIP),
		Protocol: layers.IPProtocolUDP, Version: 4, TTL: outerTTL,
	}
	outerUDP := &layers.UDP{SrcPort: vxlanUDPPort, DstPort: vxlanUDPPort}
	if err := outerUDP.SetNetworkLayerForChecksum(outerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum returns the error %v", err)
	}
	innerEth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 3},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 4},
		EthernetType: layers.EthernetTypeIPv4,
	}
	innerIP := &layers.IPv4{
		SrcIP: net.ParseIP(srcIP), DstIP: net.ParseIP(dstIP),
		Protocol: layers.IPProtocolUDP, Version: 4, TTL: innerTTL,
	}
	innerUDP := &layers.UDP{SrcPort: srcPort, DstPort: dstPort}
	if err := innerUDP.SetNetworkLayerForChecksum(innerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum returns the error %v", err)
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	err := gopacket.SerializeLayers(buf, opts, outerEth, outerIP, outerUDP,
		&layers.VXLAN{ValidIDFlag: true, VNI: 100}, innerEth, innerIP, innerUDP, gopacket.Payload(payload))
	if err != nil {
		t.Fatalf("SerializeLayers returns the error %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}
