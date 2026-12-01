package ja4plus

import (
	"encoding/binary"
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// The JA4T connection table keys every direction by the grouping pair, which is the innermost
// IP layer. The quoted SYN of `QuotedTCPConnection` names the inner pair too, and
// `GetShardKey` reads the same pair. #900 holds the repair, and the port half follows the
// ruling of #890.

const (
	tunnelSYNSrcPort = 54321
	tunnelSYNDstPort = 443
)

// buildVXLANSYN returns one VXLAN packet that carries a TCP SYN between the inner addresses.
// Every call uses the same outer address pair.
func buildVXLANSYN(t *testing.T, innerSrc, innerDst string) gopacket.Packet {
	t.Helper()

	outerIP := &layers.IPv4{
		SrcIP: net.ParseIP(tunnelOuterSrcIP), DstIP: net.ParseIP(tunnelOuterDstIP),
		Protocol: layers.IPProtocolUDP, Version: 4, TTL: 64,
	}
	outerUDP := &layers.UDP{SrcPort: vxlanUDPPort, DstPort: vxlanUDPPort}
	if err := outerUDP.SetNetworkLayerForChecksum(outerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum returns the error %v", err)
	}
	innerIP := &layers.IPv4{
		SrcIP: net.ParseIP(innerSrc), DstIP: net.ParseIP(innerDst),
		Protocol: layers.IPProtocolTCP, Version: 4, TTL: 64,
	}
	innerTCP := &layers.TCP{SrcPort: tunnelSYNSrcPort, DstPort: tunnelSYNDstPort, SYN: true, Window: 64240}
	if err := innerTCP.SetNetworkLayerForChecksum(innerIP); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum returns the error %v", err)
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	err := gopacket.SerializeLayers(buf, opts,
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2},
			EthernetType: layers.EthernetTypeIPv4},
		outerIP, outerUDP, &layers.VXLAN{ValidIDFlag: true, VNI: 100},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 3}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 4},
			EthernetType: layers.EthernetTypeIPv4},
		innerIP, innerTCP)
	if err != nil {
		t.Fatalf("SerializeLayers returns the error %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// buildQuotedCopyOfVXLANSYN returns one ICMP error message that quotes the SYN of
// `buildVXLANSYN` for the same inner addresses.
func buildQuotedCopyOfVXLANSYN(t *testing.T, innerSrc, innerDst string) gopacket.Packet {
	t.Helper()

	quotedTCP := make([]byte, 20)
	binary.BigEndian.PutUint16(quotedTCP[0:2], tunnelSYNSrcPort)
	binary.BigEndian.PutUint16(quotedTCP[2:4], tunnelSYNDstPort)
	quotedTCP[12] = 5 << 4
	quotedTCP[13] = 0x02
	binary.BigEndian.PutUint16(quotedTCP[14:16], 64240)

	quotedIP := make([]byte, 20+len(quotedTCP))
	quotedIP[0] = 0x45
	binary.BigEndian.PutUint16(quotedIP[2:4], uint16(len(quotedIP)))
	quotedIP[8] = 64
	quotedIP[9] = byte(layers.IPProtocolTCP)
	copy(quotedIP[12:16], net.ParseIP(innerSrc).To4())
	copy(quotedIP[16:20], net.ParseIP(innerDst).To4())
	copy(quotedIP[20:], quotedTCP)

	ip := &layers.IPv4{
		SrcIP: []byte{10, 128, 128, 128}, DstIP: net.ParseIP(innerSrc).To4(),
		Protocol: layers.IPProtocolICMPv4, Version: 4, TTL: 64,
	}
	icmp := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeDestinationUnreachable, 13)}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	err := gopacket.SerializeLayers(buf, opts,
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2},
			EthernetType: layers.EthernetTypeIPv4},
		ip, icmp, gopacket.Payload(quotedIP))
	if err != nil {
		t.Fatalf("the serializer failed: %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestJA4TWritesOneValueForATunneledSYNThenItsQuotedCopy(t *testing.T) {
	fp := NewJA4T()

	opening, _ := fp.ProcessPacket(buildVXLANSYN(t, tunnelInnerSrcIP, tunnelInnerDstIP))
	quoted, _ := fp.ProcessPacket(buildQuotedCopyOfVXLANSYN(t, tunnelInnerSrcIP, tunnelInnerDstIP))

	if len(opening) != 1 || len(quoted) != 0 {
		t.Errorf("the tunneled SYN wrote %d values and its quoted copy wrote %d, want 1 and 0",
			len(opening), len(quoted))
	}
}

func TestJA4TWritesOneValueForAQuotedCopyThenTheTunneledSYN(t *testing.T) {
	fp := NewJA4T()

	quoted, _ := fp.ProcessPacket(buildQuotedCopyOfVXLANSYN(t, tunnelInnerSrcIP, tunnelInnerDstIP))
	opening, _ := fp.ProcessPacket(buildVXLANSYN(t, tunnelInnerSrcIP, tunnelInnerDstIP))

	if len(quoted) != 1 || len(opening) != 0 {
		t.Errorf("the quoted copy wrote %d values and the tunneled SYN wrote %d, want 1 and 0",
			len(quoted), len(opening))
	}
}

func TestJA4TWritesTwoValuesForTwoInnerConnectionsUnderOneOuterPair(t *testing.T) {
	fp := NewJA4T()

	first, _ := fp.ProcessPacket(buildVXLANSYN(t, "10.16.27.12", "10.16.27.131"))
	second, _ := fp.ProcessPacket(buildVXLANSYN(t, "10.16.27.13", "10.16.27.131"))

	if len(first) != 1 || len(second) != 1 {
		t.Errorf("the two inner connections wrote %d and %d values, want 1 and 1", len(first), len(second))
	}
}

func TestJA4TCleanupConnectionReachesTheKeyOfATunneledConnection(t *testing.T) {
	fp := NewJA4T()

	_, _ = fp.ProcessPacket(buildVXLANSYN(t, tunnelInnerSrcIP, tunnelInnerDstIP))
	fp.CleanupConnection(tunnelInnerSrcIP, tunnelSYNSrcPort, tunnelInnerDstIP, tunnelSYNDstPort, "tcp")
	again, _ := fp.ProcessPacket(buildVXLANSYN(t, tunnelInnerSrcIP, tunnelInnerDstIP))

	if len(again) != 1 {
		t.Errorf("a SYN after CleanupConnection wrote %d values, want 1", len(again))
	}
}
