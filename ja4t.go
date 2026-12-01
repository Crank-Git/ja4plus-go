package ja4plus

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// maxJA4TConnections bounds the table of connections that JA4T follows.
// Every packet is untrusted input, and a sender opens a connection at no cost, so the table
// needs a bound. `MAX_TRACKED_CONNECTIONS` of `ja4plus/fingerprinters/ja4t.py` of the port
// states the same value. No FoxIO source addresses a state table.
const maxJA4TConnections = 10000

// ja4tConnectionAge drops a connection that sent no packet for 600 seconds.
// A client retransmits a SYN after 1, 3, 7, 15, 31 and 63 seconds on Linux, and the last gap
// is 64 seconds, so the age holds well above one retransmission gap.
// `CONNECTION_TIMEOUT_SECONDS` of the port states the same value.
const ja4tConnectionAge = 600 * time.Second

// ja4tConnectionEvictionInterval runs the age pass once for each 1000 packets.
// The pass reads every key of a table that holds 10000 keys at most, so a pass on each packet
// would cost more than the fingerprint. The entry bound holds the memory between two passes.
const ja4tConnectionEvictionInterval = 1000

// JA4TFingerprinter fingerprints TCP SYN packets (client-side).
//
// It writes a value for the SYN that opened the connection, and it writes none for a
// retransmitted SYN or for a connection picked up mid-stream. The maintainer ruled that
// reading on 2026-12-01 UTC under #890, and
// `zeek/scripts/fingerprints/ja4t/main.zeek:86-90` at `aaf2113` states it.
//
// One JA4TFingerprinter serves one goroutine. It holds state that no lock guards.
// Give each goroutine its own instance, or share one SyncProcessor.
// `Processor.GetShardKey` returns one key for both directions of a connection, and for an
// ICMP error message that quotes a TCP header it returns the key of the connection the
// header names. So a shard holds every direction of its connections and every quoted SYN
// of them.
type JA4TFingerprinter struct {
	// connections names each direction of a connection that sent a packet. A SYN writes a
	// value only when its direction is absent.
	connections map[string]struct{}
	// connectionKeys holds the recency order of connections, for its entry bound and age bound.
	connectionKeys boundedKeys
}

// NewJA4T creates a new JA4T fingerprinter.
func NewJA4T() *JA4TFingerprinter {
	return &JA4TFingerprinter{connections: make(map[string]struct{})}
}

// ProcessPacket processes a packet and returns JA4T fingerprint results for SYN packets.
func (f *JA4TFingerprinter) ProcessPacket(packet gopacket.Packet) ([]FingerprintResult, error) {
	if f.connections == nil {
		f.connections = make(map[string]struct{})
	}

	tcp := parser.GetTCPLayer(packet)
	opens := true
	if tcp != nil {
		opens = f.admitDirection(packet, tcp)
	} else {
		// The maintainer ruled split T1 on 2026-08-14, under #484, and the library reads the
		// TCP header that an ICMP error message quotes.
		// `wireshark/source/packet-ja4.c:1281` matches the field abbreviation `tcp.flags`
		// anywhere in the protocol tree, and the per-packet vector holds 31 such values in
		// `ssh2.pcapng`. `ja4t_test.go` holds the ruling, #484 is the reversal
		// path, and `Crank-Git/ja4plus#610` carries the port half.
		// **The maintainer narrowed that ruling on 2026-12-01 UTC, under #890.** A quoted SYN
		// joins the connection it names, by the addresses of the quoted IPv4 header. The quoted
		// SYN and the SYN of that connection give one value between them, and whichever packet
		// arrives first writes it. The Zeek script reads no ICMP message, and the port reads the
		// same rule. `ja4t_opening_syn_test.go` holds the tests.
		var srcIP, dstIP string
		tcp, srcIP, dstIP = parser.QuotedTCPConnection(packet)
		if tcp != nil {
			opens = f.admitKey(ja4tConnectionKey(srcIP, uint16(tcp.SrcPort), dstIP, uint16(tcp.DstPort)),
				parser.GetPacketTimestamp(packet))
		}
	}
	if tcp == nil {
		return nil, nil
	}
	// The line below tests two bits, and it reads no other flag. The maintainer ruled that
	// selection on 2026-08-13, under #126, and it stands under #890. The dissector at
	// `aaf2113` masks the flags, and `wireshark/source/packet-ja4.c:1283-1318` tests a SYN as
	// `(tcp_flags & 0x012) == 0x002` after it drops the congestion bits. So a SYN that carries
	// the ECN flags reaches a value. `rust/ja4/src/tcp.rs:151` of the frozen record tests the
	// same two bits. The port holds the bit test at `ja4plus/fingerprinters/ja4t.py:159`.
	// `ja4t_test.go` holds the ruling, and a reversal changes both repositories.
	if !tcp.SYN || tcp.ACK || !opens {
		return nil, nil
	}
	fp := generateTCPFingerprint(packet, tcp, "ja4t")
	return []FingerprintResult{*fp}, nil
}

// Reset clears the connection table.
func (f *JA4TFingerprinter) Reset() {
	f.connections = make(map[string]struct{})
	f.connectionKeys.reset()
}

// CleanupConnection removes both directions of the connection from the table, so that a
// later SYN of the same address pair writes a value again.
// The caller names the two endpoints in either order.
func (f *JA4TFingerprinter) CleanupConnection(srcIP string, srcPort uint16, dstIP string, dstPort uint16, proto string) {
	f.dropConnection(ja4tConnectionKey(srcIP, srcPort, dstIP, dstPort))
	f.dropConnection(ja4tConnectionKey(dstIP, dstPort, srcIP, srcPort))
}

// ja4tConnectionKey names one direction of one connection by the grouping address pair.
func ja4tConnectionKey(srcIP string, srcPort uint16, dstIP string, dstPort uint16) string {
	return fmt.Sprintf("%s:%d-%s:%d", srcIP, srcPort, dstIP, dstPort)
}

// dropConnection removes one direction from the table and from the recency order.
func (f *JA4TFingerprinter) dropConnection(key string) {
	delete(f.connections, key)
	f.connectionKeys.remove(key)
}

// admitDirection records one packet of its direction, and it holds the entry bound and the
// age bound. It returns true when this packet is the first packet of its direction that the
// table holds. A SYN opens the connection only then.
//
// A FIN or a RST ends the connection, so it removes both directions. The next SYN of that
// address pair opens a new connection.
func (f *JA4TFingerprinter) admitDirection(packet gopacket.Packet, tcp *layers.TCP) bool {
	// The key reads the grouping pair, the innermost IP layer. The quoted SYN of
	// `QuotedTCPConnection` names the inner pair too, so a tunneled SYN and its quoted copy
	// meet, and two inner connections under one outer pair stay apart. `GetShardKey` reads
	// the same pair.
	srcIP, dstIP, _ := parser.GetGroupingIPInfo(packet)
	srcPort, dstPort := uint16(tcp.SrcPort), uint16(tcp.DstPort)
	opens := f.admitKey(ja4tConnectionKey(srcIP, srcPort, dstIP, dstPort), parser.GetPacketTimestamp(packet))

	if tcp.FIN || tcp.RST {
		f.CleanupConnection(srcIP, srcPort, dstIP, dstPort, "tcp")
	}

	return opens
}

// admitKey records one packet of the direction, and it holds the entry bound and the age
// bound. It returns true when the table held no entry for the direction before this packet.
func (f *JA4TFingerprinter) admitKey(key string, now time.Time) bool {
	f.connectionKeys.admit(key, now, maxJA4TConnections,
		ja4tConnectionAge, ja4tConnectionEvictionInterval, f.dropConnection)

	// The age pass of admit can remove this key, and the packet then opens the connection
	// again.
	_, held := f.connections[key]
	if !held {
		f.connections[key] = struct{}{}
	}

	return !held
}

// The lengths of the two options whose value JA4T reads. RFC 9293 section 3.1 states 4 for
// the segment size, and RFC 7323 section 2.2 states 3 for the window scale. Each length
// counts the kind byte and the length byte.
const (
	tcpOptionLengthMSS         = 4
	tcpOptionLengthWindowScale = 3
)

// tcpOptionEntries returns the JA4T part b entries, the maximum segment size and the
// window scale that a raw TCP option region holds.
//
// It reads the raw bytes, because `gopacket` reports the first End-of-Option-List byte and
// drops every byte after it. `layers/tcp.go:360-366` at `v1.7.7` appends one option for
// that byte, assigns the rest of the header to `tcp.Padding`, and breaks the option loop. The
// maintainer ruled on 2026-08-12 that part b holds one entry for each option byte, and
// #297 records the ruling.
//
// A packet carries the option bytes, so an attacker controls them. The read stops at the
// first length the region does not hold, and it slices no byte past the end. An option
// that the read stops at adds no entry.
func tcpOptionEntries(region []byte) (entries []string, mss uint16, wscale uint8) {
	for i := 0; i < len(region); {
		kind := layers.TCPOptionKind(region[i])
		length := 1
		var data []byte
		if kind != layers.TCPOptionKindEndList && kind != layers.TCPOptionKindNop {
			if i+1 >= len(region) {
				break
			}
			length = int(region[i+1])
			// A length below 2 advances the read by nothing, and the loop never ends.
			if length < 2 || i+length > len(region) {
				break
			}
			data = region[i+2 : i+length]
		}
		// Part b holds the kind of every option, and not the kinds of a name list. #808
		// records the reading: `testdata/foxio-record/reference/rust/ja4/src/tcp.rs:70` and
		// `wireshark/source/packet-ja4.c:1485-1487` each write every `tcp.option_kind`.
		entries = append(entries, strconv.Itoa(int(kind)))
		// The segment size is read only from an option of length 4, and the window scale
		// only from an option of length 3. The maintainer ruled this on 2026-10-01 UTC, and
		// #814 is the reversal path. FoxIO `testdata/foxio-record/reference/rust/ja4/src/tcp.rs:76-82` and
		// `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1461-1466` at `16b96d95` read the fields that the
		// Wireshark core adds only at those lengths. The port reads the same lengths at
		// `ja4plus/utils/tcp_options.py:115-118`, at tag `v1.3.0`. The ruling declines
		// `testdata/foxio-record/reference/zeek/src/ja4t.cc:87-93`, which reads any length.
		switch kind {
		case layers.TCPOptionKindMSS:
			if length == tcpOptionLengthMSS {
				mss = binary.BigEndian.Uint16(data)
			}
		case layers.TCPOptionKindWindowScale:
			if length == tcpOptionLengthWindowScale {
				wscale = data[0]
			}
		}
		i += length
	}
	return entries, mss, wscale
}

// tcpOptionRegion returns the raw TCP option bytes of the header.
//
// `gopacket` assigns `tcp.Contents` the whole header at `layers/tcp.go:354` of `v1.7.7`,
// so the slice after the first 20 bytes holds every option byte. It returns nil for a
// header that carries no option.
//
// The data offset states the header length, and a crafted segment states a length the
// segment does not hold. `layers/tcp.go:348-352` assigns `tcp.Contents = data` for such a
// segment, and that slice holds the payload as well as the header. `layers/tcp.go:671-674`
// adds the layer before it reads the error, so a fingerprinter reads that segment. The
// bound below returns nil for it, which is what `tcp.Options` reported before #297.
func tcpOptionRegion(tcp *layers.TCP) []byte {
	const tcpHeaderLength = 20
	headerLength := int(tcp.DataOffset) * 4
	if headerLength <= tcpHeaderLength || headerLength > len(tcp.Contents) {
		return nil
	}
	return tcp.Contents[tcpHeaderLength:headerLength]
}

// generateTCPFingerprint returns the four-part value of a TCP header.
// JA4T reads a SYN packet, and JA4TS reads a SYN-ACK packet. Both methods call it.
// Format: {window_size}_{options}_{mss}_{wscale}
//
// It returns a non-nil result for every packet, and no input makes it fail. Each read of
// the header writes a default rather than an error, so the value holds four parts on every
// input. A zero-valued header reaches `0_00_00_00`.
//
// A caller therefore needs no nil test. Issue #508 deleted the dead nil test of both
// callers: `ProcessPacket` of `ja4t.go` and `ProcessPacket` of `ja4ts.go`.
// `TestGenerateTCPFingerprintReturnsANonNilResultForEveryPacket` and
// `TestGenerateTCPFingerprintHoldsOneReturnOfACompositeLiteralAddress` hold the contract,
// and each one fails when a later change makes the function fallible.
func generateTCPFingerprint(packet gopacket.Packet, tcp *layers.TCP, fpType string) *FingerprintResult {
	windowSize := tcp.Window

	// The two-digit form keys on the value, and never on the presence of the option. An
	// absent option and an option that carries zero therefore write the same part.
	// Ruling #125 states the form, and `wireshark/source/packet-ja4.c:691` and
	// `zeek/scripts/fingerprints/ja4t/main.zeek:231` each test the value.
	optionParts, mss, wscale := tcpOptionEntries(tcpOptionRegion(tcp))

	optionsStr := "00"
	if len(optionParts) > 0 {
		optionsStr = strings.Join(optionParts, "-")
	}

	// Part c and part d take different forms above zero. Zeek writes part c as
	// `fmt("%02d", ...)` at `zeek/scripts/fingerprints/ja4t/main.zeek:229`, so a segment size below 10 carries
	// a leading zero. Zeek writes part d as `"%d"` above zero at
	// `zeek/scripts/fingerprints/ja4t/main.zeek:234`, so a window scale carries none.
	// `wireshark/source/packet-ja4.c:687-699` writes the same two forms.
	wscaleStr := "00"
	if wscale != 0 {
		wscaleStr = strconv.Itoa(int(wscale))
	}

	fingerprint := fmt.Sprintf("%d_%s_%02d_%s", windowSize, optionsStr, mss, wscaleStr)
	srcIP, dstIP, _, _ := parser.GetIPInfo(packet)

	return &FingerprintResult{
		Fingerprint: fingerprint,
		Type:        fpType,
		SrcIP:       srcIP,
		DstIP:       dstIP,
		SrcPort:     uint16(tcp.SrcPort),
		DstPort:     uint16(tcp.DstPort),
		Timestamp:   parser.GetPacketTimestamp(packet),
	}
}

// ComputeJA4T is a one-shot function that computes the JA4T fingerprint for a single packet.
func ComputeJA4T(packet gopacket.Packet) string {
	fp := NewJA4T()
	results, _ := fp.ProcessPacket(packet)
	if len(results) > 0 {
		return results[0].Fingerprint
	}
	return ""
}
