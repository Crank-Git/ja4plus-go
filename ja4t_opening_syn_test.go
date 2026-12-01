package ja4plus

import (
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// buildFlaggedTCPPacketWithEnd returns one client packet that carries the FIN flag or the
// RST flag. It ends the connection of the port pair.
func buildFlaggedTCPPacketWithEnd(t *testing.T, srcPort, dstPort uint16, fin, rst bool) gopacket.Packet {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		SrcIP:    []byte{192, 168, 1, 1},
		DstIP:    []byte{10, 0, 0, 1},
		Protocol: layers.IPProtocolTCP,
		Version:  4,
		TTL:      64,
	}
	tcp := &layers.TCP{SrcPort: layers.TCPPort(srcPort), DstPort: layers.TCPPort(dstPort), FIN: fin, RST: rst}
	_ = tcp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		t.Fatalf("the serializer failed: %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

// The maintainer ruled on 2026-12-01 UTC, under #890, that JA4T reads the SYN that opened
// the connection alone. This file holds that ruling, and #890 is the reversal path.
// `zeek/scripts/fingerprints/ja4t/main.zeek:86-90` at `aaf2113` states the rule: a
// retransmitted SYN and a connection picked up mid-stream write no value. The port half is
// `Crank-Git/ja4plus#829`, and a reversal changes both repositories.

func TestJA4TWritesOneValueForARepeatedSYNOfOneConnection(t *testing.T) {
	fp := NewJA4T()
	syn := buildTCPPacket(t, 40001, 80, true, false, 64240, nil)

	first, _ := fp.ProcessPacket(syn)
	second, _ := fp.ProcessPacket(syn)
	third, _ := fp.ProcessPacket(syn)

	if len(first) != 1 {
		t.Fatalf("the first SYN wrote %d values, want 1", len(first))
	}
	if len(second) != 0 || len(third) != 0 {
		t.Errorf("a repeated SYN wrote %d and %d values, want 0 and 0", len(second), len(third))
	}
}

func TestJA4TWritesNoValueForASYNAfterAClientPacket(t *testing.T) {
	fp := NewJA4T()
	data := buildTCPPacket(t, 40002, 80, false, true, 502, nil)
	syn := buildTCPPacket(t, 40002, 80, true, false, 64240, nil)

	if got, _ := fp.ProcessPacket(data); len(got) != 0 {
		t.Fatalf("an ACK packet wrote %d values, want 0", len(got))
	}
	if got, _ := fp.ProcessPacket(syn); len(got) != 0 {
		t.Errorf("a SYN after a client packet wrote %d values, want 0", len(got))
	}
}

func TestJA4TWritesOneValueForEachConnection(t *testing.T) {
	fp := NewJA4T()

	for port := uint16(41000); port < 41005; port++ {
		got, _ := fp.ProcessPacket(buildTCPPacket(t, port, 80, true, false, 64240, nil))
		if len(got) != 1 {
			t.Errorf("the SYN of port %d wrote %d values, want 1", port, len(got))
		}
	}
}

func TestJA4TCountsNoServerPacketAsAClientPacket(t *testing.T) {
	fp := NewJA4T()
	// The server of port 80 answers the client of port 40003. The reverse direction holds
	// its own entry, so the answer leaves the client direction untouched.
	synAck := buildTCPPacket(t, 80, 40003, true, true, 65535, nil)
	syn := buildTCPPacket(t, 40003, 80, true, false, 64240, nil)

	_, _ = fp.ProcessPacket(synAck)
	if got, _ := fp.ProcessPacket(syn); len(got) != 1 {
		t.Errorf("the SYN after a SYN-ACK of the other direction wrote %d values, want 1", len(got))
	}
}

func TestJA4TWritesAValueAgainAfterAnEndedConnection(t *testing.T) {
	for _, name := range []string{"cleanup", "reset"} {
		t.Run(name, func(t *testing.T) {
			fp := NewJA4T()
			syn := buildTCPPacket(t, 40004, 80, true, false, 64240, nil)
			_, _ = fp.ProcessPacket(syn)

			if name == "cleanup" {
				fp.CleanupConnection("192.168.1.1", 40004, "10.0.0.1", 80, "tcp")
			} else {
				fp.Reset()
			}

			if got, _ := fp.ProcessPacket(syn); len(got) != 1 {
				t.Errorf("the SYN after %s wrote %d values, want 1", name, len(got))
			}
		})
	}
}

func TestJA4TReleasesTheStateOfAConnectionThatSendsAFIN(t *testing.T) {
	fp := NewJA4T()
	syn := buildTCPPacket(t, 40005, 80, true, false, 64240, nil)
	_, _ = fp.ProcessPacket(syn)

	fin := buildFlaggedTCPPacketWithEnd(t, 40005, 80, true, false)
	_, _ = fp.ProcessPacket(fin)

	if len(fp.connections) != 0 {
		t.Errorf("the table holds %d entries after a FIN, want 0", len(fp.connections))
	}
	if got, _ := fp.ProcessPacket(syn); len(got) != 1 {
		t.Errorf("the SYN of a reused port wrote %d values, want 1", len(got))
	}
}

func TestJA4TReleasesTheStateOfAConnectionThatSendsARST(t *testing.T) {
	fp := NewJA4T()
	_, _ = fp.ProcessPacket(buildTCPPacket(t, 40006, 80, true, false, 64240, nil))
	_, _ = fp.ProcessPacket(buildFlaggedTCPPacketWithEnd(t, 40006, 80, false, true))

	if len(fp.connections) != 0 {
		t.Errorf("the table holds %d entries after a RST, want 0", len(fp.connections))
	}
}

func TestJA4TKeepsTheConnectionTableAtItsCap(t *testing.T) {
	fp := NewJA4T()

	for i := 0; i < maxJA4TConnections+500; i++ {
		port := uint16(1024 + i%60000)
		pkt := buildTCPPacket(t, port, uint16(80+i/60000), true, false, 64240, nil)
		_, _ = fp.ProcessPacket(pkt)
		if got := len(fp.connections); got > maxJA4TConnections {
			t.Fatalf("after %d connections the table holds %d entries, cap %d", i+1, got, maxJA4TConnections)
		}
	}

	if got := len(fp.connections); got != maxJA4TConnections {
		t.Errorf("the table holds %d entries, want %d", got, maxJA4TConnections)
	}
	if got := fp.connectionKeys.count(); got != maxJA4TConnections {
		t.Errorf("the recency order holds %d keys, want %d", got, maxJA4TConnections)
	}
}

// The maintainer ruled on 2026-12-01 UTC, under #890, that a SYN quoted in an ICMP error
// message joins the connection it names. The quoted SYN and the SYN of that connection give
// one value between them. #890 narrows split T1 of #484, and the port reads the same rule.
// `buildICMPQuotedSYNPacket` quotes the SYN of 172.16.225.48:55606 to 172.16.225.46:22.

// buildQuotedConnectionSYN returns the SYN that `buildICMPQuotedSYNPacket` quotes.
func buildQuotedConnectionSYN(t *testing.T) gopacket.Packet {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		DstMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		SrcIP:    []byte{172, 16, 225, 48},
		DstIP:    []byte{172, 16, 225, 46},
		Protocol: layers.IPProtocolTCP,
		Version:  4,
		TTL:      64,
	}
	tcp := &layers.TCP{SrcPort: 55606, DstPort: 22, SYN: true, Window: 64240}
	_ = tcp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		t.Fatalf("the serializer failed: %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestJA4TWritesOneValueForAQuotedSYNThenTheSYNOfThatConnection(t *testing.T) {
	fp := NewJA4T()

	quoted, _ := fp.ProcessPacket(buildICMPQuotedSYNPacket(t, 0x02))
	opening, _ := fp.ProcessPacket(buildQuotedConnectionSYN(t))

	if len(quoted) != 1 || len(opening) != 0 {
		t.Errorf("the quoted SYN wrote %d values and the SYN wrote %d, want 1 and 0", len(quoted), len(opening))
	}
}

func TestJA4TWritesOneValueForTheSYNThenAQuotedCopyOfIt(t *testing.T) {
	fp := NewJA4T()

	opening, _ := fp.ProcessPacket(buildQuotedConnectionSYN(t))
	quoted, _ := fp.ProcessPacket(buildICMPQuotedSYNPacket(t, 0x02))

	if len(opening) != 1 || len(quoted) != 0 {
		t.Errorf("the SYN wrote %d values and the quoted copy wrote %d, want 1 and 0", len(opening), len(quoted))
	}
}

func TestJA4TWritesOneValueForTwoQuotedCopiesOfOneSYN(t *testing.T) {
	fp := NewJA4T()

	first, _ := fp.ProcessPacket(buildICMPQuotedSYNPacket(t, 0x02))
	second, _ := fp.ProcessPacket(buildICMPQuotedSYNPacket(t, 0x02))

	if len(first) != 1 || len(second) != 0 {
		t.Errorf("the two quoted copies wrote %d and %d values, want 1 and 0", len(first), len(second))
	}
}

func TestJA4TJoinsAQuotedSYNToNoOtherAddressPair(t *testing.T) {
	fp := NewJA4T()

	_, _ = fp.ProcessPacket(buildICMPQuotedSYNPacket(t, 0x02))
	if got, _ := fp.ProcessPacket(buildTCPPacket(t, 55606, 22, true, false, 64240, nil)); len(got) != 1 {
		t.Errorf("a SYN of another address pair wrote %d values, want 1", len(got))
	}
}

// A quoted SYN arrives in an ICMP packet, and the packet carries neither a TCP layer nor a UDP
// layer. `GetShardKey` therefore reads the quoted header, so the quoted SYN reaches the shard
// that holds the connection. A shard that held no connection entry would write a second
// value for it. #890 holds the ruling.

// buildQuotedConnectionReply returns a SYN-ACK of the connection that the quoted SYN opens.
func buildQuotedConnectionReply(t *testing.T) gopacket.Packet {
	t.Helper()

	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x02},
		DstMAC:       []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		SrcIP:    []byte{172, 16, 225, 46},
		DstIP:    []byte{172, 16, 225, 48},
		Protocol: layers.IPProtocolTCP,
		Version:  4,
		TTL:      64,
	}
	tcp := &layers.TCP{SrcPort: 22, DstPort: 55606, SYN: true, ACK: true, Window: 65535}
	_ = tcp.SetNetworkLayerForChecksum(ip)

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, tcp); err != nil {
		t.Fatalf("the serializer failed: %v", err)
	}

	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func TestGetShardKeyGivesAQuotedSYNTheKeyOfTheConnectionItNames(t *testing.T) {
	proc := NewProcessor()

	want := proc.GetShardKey(buildQuotedConnectionSYN(t))
	if want == "" {
		t.Fatal("GetShardKey returned an empty key for a TCP packet")
	}

	if got := proc.GetShardKey(buildICMPQuotedSYNPacket(t, 0x02)); got != want {
		t.Errorf("GetShardKey returned %q for the quoted SYN, want %q", got, want)
	}
	if got := proc.GetShardKey(buildQuotedConnectionReply(t)); got != want {
		t.Errorf("GetShardKey returned %q for the reply, want %q", got, want)
	}
}

func TestShardedProcessorsWriteOneJA4TValueForAQuotedSYNAndItsConnection(t *testing.T) {
	packets := []gopacket.Packet{
		buildICMPQuotedSYNPacket(t, 0x02),
		buildQuotedConnectionSYN(t),
		buildICMPQuotedSYNPacket(t, 0x02),
	}

	for shards := 2; shards <= 16; shards++ {
		router := NewProcessor()
		procs := make([]*Processor, shards)
		for i := range procs {
			procs[i] = NewProcessor()
		}

		values := 0
		for _, packet := range packets {
			key := router.GetShardKey(packet)
			results, _ := procs[shardIndex(key, shards)].ProcessPacket(packet)
			for _, result := range results {
				if result.Type == "ja4t" {
					values++
				}
			}
		}

		if values != 1 {
			t.Errorf("%d shards wrote %d JA4T values for one connection, want 1", shards, values)
		}
	}
}

func TestGetShardKeyReturnsAnEmptyKeyForAnICMPPacketThatQuotesNoTCPHeader(t *testing.T) {
	if got := NewProcessor().GetShardKey(buildShardKeyICMPPacket()); got != "" {
		t.Errorf("GetShardKey returned %q for an ICMP packet that quotes no header, want an empty key", got)
	}
}
