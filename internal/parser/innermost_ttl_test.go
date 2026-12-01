package parser

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// buildVXLANPacketWithTTLs returns a VXLAN packet whose outer and inner IPv4 layers carry
// different time-to-live values. RFC 7348 section 5 states the port 4789.
func buildVXLANPacketWithTTLs(t *testing.T, outerTTL, innerTTL uint8) gopacket.Packet {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	outerIP := &layers.IPv4{
		Version: 4, TTL: outerTTL, Protocol: layers.IPProtocolUDP,
		SrcIP: net.ParseIP("100.20.9.2"), DstIP: net.ParseIP("100.20.9.1"),
	}
	outerUDP := &layers.UDP{SrcPort: 4789, DstPort: 4789}
	if err := outerUDP.SetNetworkLayerForChecksum(outerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	innerEth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 3},
		DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 4},
		EthernetType: layers.EthernetTypeIPv4,
	}
	innerIP := &layers.IPv4{
		Version: 4, TTL: innerTTL, Protocol: layers.IPProtocolTCP,
		SrcIP: net.ParseIP("10.16.27.12"), DstIP: net.ParseIP("10.16.27.131"),
	}
	innerTCP := &layers.TCP{SrcPort: 54321, DstPort: 443, SYN: true}
	if err := innerTCP.SetNetworkLayerForChecksum(innerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	err := gopacket.SerializeLayers(buf, opts, eth, outerIP, outerUDP,
		&layers.VXLAN{ValidIDFlag: true, VNI: 100}, innerEth, innerIP, innerTCP)
	if err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// GetInnermostTTL reads the layer after the innermost tunnel layer. Issue #873 holds the
// ruling of 2026-11-30 UTC, and Crank-Git/ja4plus#813 holds the other half.
func TestGetInnermostTTLReadsTheInnerLayerOfATunnel(t *testing.T) {
	ttl, ok := GetInnermostTTL(buildVXLANPacketWithTTLs(t, 200, 60))
	if !ok || ttl != 60 {
		t.Errorf("GetInnermostTTL returns %d and %v, want 60 and true", ttl, ok)
	}
}

func TestGetInnermostTTLReadsTheOnlyLayerOfAPacketWithoutATunnel(t *testing.T) {
	ttl, ok := GetInnermostTTL(buildIPv4Packet(t, "10.0.0.1", "10.0.0.2", 64))
	if !ok || ttl != 64 {
		t.Errorf("GetInnermostTTL returns %d and %v, want 64 and true", ttl, ok)
	}
}

func TestGetInnermostTTLReadsTheHopLimitOfIPv6(t *testing.T) {
	ttl, ok := GetInnermostTTL(buildIPv6Packet(t, "2001:db8::1", "2001:db8::2", 33))
	if !ok || ttl != 33 {
		t.Errorf("GetInnermostTTL returns %d and %v, want 33 and true", ttl, ok)
	}
}

func TestGetInnermostTTLReportsNoValueWithoutAnIPLayer(t *testing.T) {
	if _, ok := GetInnermostTTL(buildEthernetOnlyPacket(t)); ok {
		t.Errorf("GetInnermostTTL reports a value for a packet without an IP layer")
	}
}
