package ja4plus

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// quicPort is the UDP port that names the server of a QUIC flow.
// The reference reads the direction of every QUIC packet from this one number.
// `ja4plus/fingerprinters/ja4l.py:55` holds the same value.
const quicPort uint16 = 443

// quicMarker names the protocol of a QUIC connection in the third part of a JA4L value.
// A TCP connection carries a latency as its third part since #888, and a QUIC connection carries
// this marker.
// `ja4plus/fingerprinters/ja4l.py:62` defines `QUIC_MARKER = "quic"`, and the port writes
// three parts at `:549` and at `:602`. Issue #197 holds the ruling, and port issue #225
// holds the other half.
const quicMarker = "quic"

// httpMarker names an HTTP connection in the third part of a JA4L value.
// `wireshark/source/packet-ja4.c:1370` writes the format `"%d_%d_tcp"` for it.
const httpMarker = "tcp"

// latencyDivisor turns a measured time into the one-way latency that JA4L reports.
// One measurement covers a round trip. `docs/specs/foxio/JA4L.md` R6 states the rule.
const latencyDivisor = 2

// maxJA4LConnections bounds the connection table and the index that names it.
// Every packet is untrusted input. One TCP SYN opens one entry, so a sender fills the table at
// the cost of one packet for each connection.
// No FoxIO source addresses a state table. `.claude/rules/parity.md` rule 2 gives the port the
// interface this project shipped without one.
// `ja4plus/fingerprinters/ja4l.py:100` of tag `v1.1.0` builds a `BoundedStateTable` with no
// argument, so the table holds the default that `ja4plus/utils/state_table.py:52` states.
const maxJA4LConnections = 10000

// ja4lConnectionAge drops a connection that received no packet for 600 seconds.
// `ja4plus/utils/state_table.py:58` of tag `v1.1.0` states the value. The comment above that
// line records the longest gap of the shared vector set at 320.714503 seconds, in
// `ssh-r.pcap`.
const ja4lConnectionAge = 600 * time.Second

// ja4lEvictionInterval is the count of packets between two age passes.
// One pass reads every connection, so a pass on each packet costs the connection count on each
// packet. `ja4plus/utils/state_table.py:62` of tag `v1.1.0` states the value.
const ja4lEvictionInterval = 1000

type connState struct {
	timestamps map[string]time.Time // "A", "B", "C", "D" (for QUIC 4-point)
	ttls       map[string]uint8     // "client", "server"
	// isns holds the initial sequence number of each endpoint, keyed by the endpoint.
	// The client measurement point reads a relative sequence number, and a relative number
	// needs the initial sequence number that the SYN of the endpoint carries.
	isns map[string]uint32
	// clientEndpoint and serverEndpoint name the two roles that the handshake fixes.
	// The dissector reads a payload packet by these roles, and never by the packet order.
	// `wireshark/source/packet-ja4.c:434-441` states the two tests.
	clientEndpoint string
	serverEndpoint string
	direction      string // "forward" or "reverse"
	connKey        string
	proto          string // "tcp" or "udp"
	// The four fields below hold the endpoints that every result of this connection
	// reports. The first packet fixes them, because a mirror sends both directions from
	// one outer address pair and a later packet would otherwise pair that one address with
	// the opposite port. `docs/specs/spec.md` `## Changelog` records the ruling.
	reportedSrcIP   string
	reportedDstIP   string
	reportedSrcPort uint16
	reportedDstPort uint16
}

// JA4LFingerprinter generates JA4L latency fingerprints from TCP handshake
// timing or QUIC/UDP exchange timing.
//
// One JA4LFingerprinter serves one goroutine. It holds state that no lock guards.
// Give each goroutine its own instance, or share one SyncProcessor.
type JA4LFingerprinter struct {
	connections map[string]*connState
	// groupingKeys reads the grouping key of a connection from the reported key.
	// A caller of CleanupConnection holds the address pair that a FingerprintResult
	// carries, and a tunneled connection groups under the inner pair. Without this map the
	// caller names a key that `connections` never holds.
	// `ja4plus/fingerprinters/ja4l.py:100-104` holds the same map.
	groupingKeys map[string]string
	// keys holds the recency order of the connection table, and it names the connection that
	// the entry bound and the age bound remove.
	keys boundedKeys
}

// NewJA4L creates a new JA4L latency fingerprinter.
func NewJA4L() *JA4LFingerprinter {
	return &JA4LFingerprinter{
		connections:  make(map[string]*connState),
		groupingKeys: make(map[string]string),
	}
}

// ensure fills the state map that the constructor fills.
// A caller who writes `var f JA4LFingerprinter` reaches a nil map, and a write to a nil
// map panics. Every entry point calls this method first.
func (f *JA4LFingerprinter) ensure() {
	if f.connections == nil {
		f.connections = make(map[string]*connState)
	}

	if f.groupingKeys == nil {
		f.groupingKeys = make(map[string]string)
	}
}

// ProcessPacket processes a packet and returns JA4L fingerprints if a handshake
// timing measurement can be computed. Supports both TCP and UDP/QUIC.
func (f *JA4LFingerprinter) ProcessPacket(packet gopacket.Packet) ([]FingerprintResult, error) {
	f.ensure()

	// Try TCP first
	if parser.GetTCPLayer(packet) != nil {
		return f.processTCP(packet)
	}

	// Try UDP/QUIC
	if parser.GetUDPLayer(packet) != nil {
		return f.processUDP(packet)
	}

	return nil, nil
}

func (f *JA4LFingerprinter) processTCP(packet gopacket.Packet) ([]FingerprintResult, error) {
	tcpLayer := parser.GetTCPLayer(packet)
	if tcpLayer == nil {
		return nil, nil
	}

	srcIP, dstIP, _, ok := parser.GetIPInfo(packet)
	if !ok {
		return nil, nil
	}

	// The time-to-live reads the innermost IP layer, and the reported pair reads the
	// outer layer. Issue #873 holds the ruling of 2026-11-30 UTC, and
	// Crank-Git/ja4plus#813 holds the other half.
	ttl, ok := parser.GetInnermostTTL(packet)
	if !ok {
		return nil, nil
	}

	groupSrcIP, groupDstIP, grouped := parser.GetGroupingIPInfo(packet)
	if !grouped {
		return nil, nil
	}

	srcPort := uint16(tcpLayer.SrcPort)
	dstPort := uint16(tcpLayer.DstPort)

	connKey, direction := f.normalizeKey("tcp", groupSrcIP, srcPort, groupDstIP, dstPort)
	ts := parser.GetPacketTimestamp(packet)

	f.openConnection(connKey, ts)

	conn := f.getOrCreateConn(connKey, direction, "tcp")
	if conn.report(srcIP, srcPort, dstIP, dstPort) {
		f.indexReported(conn)
	}

	// The SYN of each endpoint carries the initial sequence number that every relative
	// number of that endpoint counts from.
	//
	// The two endpoint names read the grouping address pair, and never the reported pair. A
	// mirror sends both directions of one session from one outer address to one other outer
	// address, so the reported pair names the sender of every packet alike. The initial
	// sequence number of the server would then reach a name that no client packet reads, and
	// `gre-erspan-vxlan.pcap` stream 0 would reach no client value.
	source := tcpEndpoint(groupSrcIP, srcPort)

	// Point A and point B never move, and neither does the time-to-live that each one
	// carries. The maintainer ruled on 2026-12-01 UTC in #919 that JA4L reads the
	// time-to-live of the opening SYN and of the first SYN-ACK. The Zeek package does the
	// same: `zeek/scripts/fingerprints/ja4l/main.zeek:91-95` skips a retransmitted SYN, and
	// `zeek/scripts/fingerprints/ja4l/main.zeek:100-104` reads the first SYN-ACK alone. The
	// dissector differs, because `wireshark/source/packet-ja4.c:1293` and `:1307` overwrite
	// the value on each repeat. The ruling declines that behavior. The port measured the
	// repeat on `ssh2.pcapng` stream 15 in its issue #272.

	// SYN packet (not SYN-ACK).
	if tcpLayer.SYN && !tcpLayer.ACK {
		// A SYN that carries another initial sequence number opens another connection on the
		// same endpoints. The reference counts the two connections separately.
		// `ja4plus/fingerprinters/ja4l.py:433-437` holds the test.
		// `ja4plus/fingerprinters/ja4l.py:406-417` clears the state. Issue #211 holds the
		// reading.
		if conn.opensASecondConnection(source, tcpLayer.Seq) {
			conn.restart()
		}

		conn.isns[source] = tcpLayer.Seq

		// Every SYN fixes the two roles. `wireshark/source/packet-ja4.c:1287-1290` does the
		// same, so the sender of a SYN is the client.
		conn.clientEndpoint = source
		conn.serverEndpoint = tcpEndpoint(groupDstIP, dstPort)

		if _, held := conn.timestamps["A"]; held {
			return nil, nil
		}

		conn.timestamps["A"] = ts
		conn.ttls["client"] = ttl

		return nil, nil
	}

	// SYN-ACK packet.
	if tcpLayer.SYN && tcpLayer.ACK {
		conn.isns[source] = tcpLayer.Seq

		// A SYN-ACK fixes the roles only when no SYN fixed them first.
		// `wireshark/source/packet-ja4.c:1301-1305` states the condition.
		if conn.clientEndpoint == "" {
			conn.clientEndpoint = tcpEndpoint(groupDstIP, dstPort)
			conn.serverEndpoint = source
		}

		if _, held := conn.timestamps["B"]; held {
			return nil, nil
		}

		conn.timestamps["B"] = ts
		conn.ttls["server"] = ttl

		// The SYN-ACK writes no value. The dissector writes the server value on a later frame,
		// together with the client value. Issue #888 holds the ruling of 2026-12-01 UTC.
		return nil, nil
	}

	target := tcpEndpoint(groupDstIP, dstPort)

	if holdsABareACK(tcpLayer) {
		f.clientPoint(conn, tcpLayer, source, target, ts)

		return nil, nil
	}

	if len(tcpLayer.Payload) > 0 {
		return f.applicationPoint(conn, source, tcpLayer.Payload, ts), nil
	}

	return nil, nil
}

// tcpEndpoint names one endpoint of a TCP connection.
// The caller supplies the grouping address of the endpoint, which separates the two
// directions of a mirrored session. `docs/specs/spec.md` `## Changelog` round 12 states the
// two keys of a tunneled connection.
func tcpEndpoint(ip string, port uint16) string {
	return fmt.Sprintf("%s:%d", ip, port)
}

// relativeNumbers returns the relative sequence number and the relative acknowledgment
// number of one TCP packet.
//
// It returns false when the capture holds no SYN for one of the two endpoints, because a
// relative number counts from the initial sequence number that the SYN carries.
// `testdata/foxio-record/reference/python/ja4.py:561` reads the two numbers that the dissector counts. A sequence number
// wraps at 32 bits, and unsigned subtraction wraps the same way.
func (c *connState) relativeNumbers(source, target string, seq, acknowledgment uint32) (uint32, uint32, bool) {
	sourceISN, held := c.isns[source]
	if !held {
		return 0, 0, false
	}

	targetISN, held := c.isns[target]
	if !held {
		return 0, 0, false
	}

	return seq - sourceISN, acknowledgment - targetISN, true
}

// opensASecondConnection reports whether one SYN opens a second connection on the endpoints of
// a connection that this state already times.
//
// The endpoint that sends a retransmitted SYN holds the initial sequence number of that SYN
// already, so a retransmission opens no second connection.
// `ja4plus/fingerprinters/ja4l.py:435` reads the initial sequence number of the endpoint with
// `dict.get`, which matches no value when the connection holds none for that endpoint.
func (c *connState) opensASecondConnection(source string, sequence uint32) bool {
	if _, held := c.timestamps["A"]; !held {
		return false
	}

	isn, held := c.isns[source]

	return !held || isn != sequence
}

// restart drops every measurement point of one connection.
//
// Without this call a second connection on the same endpoints reads the points of the first
// one. Its client value then grows with the age of the state.
// `ja4plus/fingerprinters/ja4l.py:406-417` clears the same three maps. The port also drops the
// index of the client value it reported. This library holds no such index, because
// ProcessPacket returns every result to the caller. Issue #25 removed the results slice.
//
// The endpoints that every result reports stay, because the first packet of the address pair
// fixes them. `docs/specs/spec.md` `## Changelog` holds that ruling.
func (c *connState) restart() {
	c.timestamps = make(map[string]time.Time)
	c.ttls = make(map[string]uint8)
	c.isns = make(map[string]uint32)
	c.clientEndpoint = ""
	c.serverEndpoint = ""
}

// holdsABareACK reports whether the dissector reads the packet as the bare ACK of the handshake.
//
// `wireshark/source/packet-ja4.c:1323` tests `(tcp_flags == 0x010) && (tcp_len == 0)`. The
// flag byte loses the three congestion bits first, so `NS`, `CWR` and `ECE` do not bar the
// packet, and every other flag does.
func holdsABareACK(tcpLayer *layers.TCP) bool {
	return tcpLayer.ACK &&
		!tcpLayer.FIN && !tcpLayer.SYN && !tcpLayer.RST && !tcpLayer.PSH && !tcpLayer.URG &&
		len(tcpLayer.Payload) == 0
}

// dissectedAsHTTP reports whether the dissector finds the HTTP protocol item in the tree of
// the packet.
//
// `wireshark/source/packet-ja4.c:1355` tests `proto_find_first_finfo(tree, proto_http)`. The
// plugin primes the request fields of `interesting_hfids` at `:101-104` and no response field,
// so the item exists for a packet that carries an HTTP request and for no other packet.
// `https-connect.pcap` proves it. Frame 6 holds the HTTP response `HTTP/1.0 200 OK`, and the
// per-packet vector writes no JA4L value there. It writes the value on frame 8, which holds
// the Client Hello. `ssh2.pcapng` frame 376 holds an HTTP response too, and no frame of that
// stream holds a value. So a request decides, and a response never does.
func dissectedAsHTTP(payload []byte) bool {
	return parser.IsHTTPRequest(payload)
}

// clientPoint fixes the client measurement point at this packet.
//
// The point lands on the first bare ACK that holds the relative sequence number `1` and the
// relative acknowledgment number `1`. `wireshark/source/packet-ja4.c:1332` states the test.
// The bare ACK writes no value. The dissector writes the client value on a later frame, and
// `applicationPoint` holds that frame. The maintainer ruled on 2026-12-01 UTC in #888 that
// this library follows the dissector. #896 holds the earlier ruling that the point never
// moves, and Crank-Git/ja4plus#826 holds the other half of that one.
func (f *JA4LFingerprinter) clientPoint(
	conn *connState,
	tcpLayer *layers.TCP,
	source, target string,
	ts time.Time,
) {
	if _, written := conn.timestamps["C"]; written {
		return
	}

	if _, held := conn.timestamps["B"]; !held {
		return
	}

	if _, held := conn.ttls["client"]; !held {
		return
	}

	sequence, acknowledgment, read := conn.relativeNumbers(source, target, tcpLayer.Seq, tcpLayer.Ack)
	if !read || sequence != 1 || acknowledgment != 1 {
		return
	}

	conn.timestamps["C"] = ts
}

// applicationPoint fixes the three application points of a TCP connection, and it returns the
// two values that the packet gives.
//
// `wireshark/source/packet-ja4.c:1338-1417` states the rule. Once the bare ACK fills point C,
// point D is the first client packet that carries a payload. Point E is the first server
// packet that carries a payload after D, and point F is the next client packet that carries a
// payload. A server packet that the dissector reads as HTTP writes both values on frame E with the
// token `tcp` as the third part. A client packet that the dissector does not read as HTTP writes both values on frame F, and the third
// part is the interval between D and E for JA4L-S and between E and F for JA4L-C.
//
// The rule requires a time-to-live of the client and of the server, and a time-to-live of
// zero counts as absent. `wireshark/source/packet-ja4.c:1345` tests both.
func (f *JA4LFingerprinter) applicationPoint(conn *connState, source string, payload []byte, ts time.Time) []FingerprintResult {
	if _, held := conn.timestamps["C"]; !held {
		return nil
	}

	clientTTL, serverTTL := conn.ttls["client"], conn.ttls["server"]
	if clientTTL == 0 || serverTTL == 0 {
		return nil
	}

	fromClient := source == conn.clientEndpoint
	http := dissectedAsHTTP(payload)
	fromServer := source == conn.serverEndpoint

	if _, held := conn.timestamps["D"]; !held && fromClient {
		conn.timestamps["D"] = ts

		return nil
	}

	var results []FingerprintResult

	if _, held := conn.timestamps["D"]; held && fromServer {
		if _, held := conn.timestamps["E"]; !held {
			conn.timestamps["E"] = ts

			if http {
				results = f.writeBothValues(conn, ts, httpMarker, 0, 0)
			}
		}
	}

	if _, held := conn.timestamps["E"]; held && fromClient {
		if _, held := conn.timestamps["F"]; !held {
			// Point F fills on the first client payload after E, whether or not it is HTTP.
			// An HTTP request fills the point and writes nothing, so the connection never
			// writes a value afterward. `wireshark/source/packet-ja4.c:1385-1390` fills
			// `timestamp_F` before it tests `!is_http`.
			conn.timestamps["F"] = ts

			if !http {
				serverThird := conn.timestamps["E"].Sub(conn.timestamps["D"])
				clientThird := ts.Sub(conn.timestamps["E"])
				results = f.writeBothValues(conn, ts, "", serverThird, clientThird)
			}
		}
	}

	return results
}

// writeBothValues returns the JA4L-S value and the JA4L-C value of one frame.
// The marker is the third part when it is not empty. Otherwise the third part is the half of
// the interval that the caller passes, for each value.
func (f *JA4LFingerprinter) writeBothValues(
	conn *connState, ts time.Time, marker string, serverThird, clientThird time.Duration,
) []FingerprintResult {
	serverMarker, clientMarker := marker, marker
	if marker == "" {
		serverMarker = strconv.Itoa(int(serverThird.Microseconds()) / latencyDivisor)
		clientMarker = strconv.Itoa(int(clientThird.Microseconds()) / latencyDivisor)
	}

	// The reference writes the server value before the client value on one frame.
	// `wireshark/source/packet-ja4.c:1392-1413` updates `hf_ja4ls` and then `hf_ja4l`.
	results := f.emitResult("JA4L-S", conn.timestamps["B"].Sub(conn.timestamps["A"]),
		conn.ttls["server"], conn, ts, serverMarker)

	return append(results, f.emitResult("JA4L-C", conn.timestamps["C"].Sub(conn.timestamps["B"]),
		conn.ttls["client"], conn, ts, clientMarker)...)
}

func (f *JA4LFingerprinter) processUDP(packet gopacket.Packet) ([]FingerprintResult, error) {
	udp := parser.GetUDPLayer(packet)
	if udp == nil {
		return nil, nil
	}

	// JA4L reads a UDP flow only when the flow carries QUIC. An NTP flow reaches this
	// method, and the reference produces no value for it.
	// `ja4plus/fingerprinters/ja4l.py:554-558` states the rule, and issue #173 holds the
	// reading.
	if !parser.HasQUICLongHeader(udp.Payload) {
		return nil, nil
	}

	srcIP, dstIP, _, ok := parser.GetIPInfo(packet)
	if !ok {
		return nil, nil
	}

	// The time-to-live reads the innermost IP layer, and the reported pair reads the
	// outer layer. Issue #873 holds the ruling of 2026-11-30 UTC, and
	// Crank-Git/ja4plus#813 holds the other half.
	ttl, ok := parser.GetInnermostTTL(packet)
	if !ok {
		return nil, nil
	}

	groupSrcIP, groupDstIP, grouped := parser.GetGroupingIPInfo(packet)
	if !grouped {
		return nil, nil
	}

	srcPort := uint16(udp.SrcPort)
	dstPort := uint16(udp.DstPort)

	// The reference reads the direction of a QUIC flow from the UDP port alone.
	// A flow whose two ports are the QUIC port names no server. The direction of such a
	// packet is unknown, and every value it gives is a guess.
	// `ja4plus/fingerprinters/ja4l.py:561-566` states the rule.
	toServer := dstPort == quicPort
	fromServer := srcPort == quicPort
	if toServer == fromServer {
		return nil, nil
	}
	isClient := toServer

	connKey, direction := f.normalizeKey("udp", groupSrcIP, srcPort, groupDstIP, dstPort)
	ts := parser.GetPacketTimestamp(packet)

	f.openConnection(connKey, ts)

	conn := f.getOrCreateConn(connKey, direction, "udp")
	if conn.report(srcIP, srcPort, dstIP, dstPort) {
		f.indexReported(conn)
	}

	// The reference reads every QUIC packet of a datagram, and each one fills its own point.
	// `testdata/foxio/reference/wireshark/source/packet-ja4.c:1435` runs once for each `quic.long.packet_type` field of
	// a frame, and Zeek raises one QUIC event for each packet (`testdata/foxio/reference/zeek/scripts/fingerprints/ja4l/main.zeek:199,238`). Issue #927 holds the reading,
	// and the port half is Crank-Git/ja4plus#826.
	// A datagram whose first length field the parser cannot bound reads as one packet, so
	// a malformed tail never hides the packet before it.
	packets := parser.SplitQUICDatagram(udp.Payload)
	if len(packets) == 0 {
		packets = [][]byte{udp.Payload}
	}

	var results []FingerprintResult
	for _, packet := range packets {
		if !parser.HasQUICLongHeader(packet) {
			continue
		}
		results = append(results, f.readQUICPacket(conn, packet, isClient, ts, ttl)...)
	}

	return results, nil
}

// readQUICPacket fills the next QUIC measurement point from one packet of a datagram.
// It returns the JA4LS and JA4L values when the packet fills point D.
func (f *JA4LFingerprinter) readQUICPacket(conn *connState, packet []byte, isClient bool, ts time.Time, ttl uint8) []FingerprintResult {
	// 4-point QUIC timing: A (client) -> B (server) -> C (server) -> D (client)
	// `ja4plus/fingerprinters/ja4l.py:589-599` fills the two client points in that order.
	// Issue #186 holds the reading.
	if _, ok := conn.timestamps["A"]; !ok && isClient {
		conn.timestamps["A"] = ts
		conn.ttls["client"] = ttl
		return nil
	}

	// Point B fills here, and the server value reaches the caller at point D below.
	// `wireshark/source/packet-ja4.c:1459-1480` writes `hf_ja4ls` and `hf_ja4l` inside the
	// branch that fills `timestamp_D`, so one frame carries both values. Issue #447 holds
	// the measurement, and `ja4ls_test.go` holds the frame.
	if _, ok := conn.timestamps["A"]; ok {
		if _, ok := conn.timestamps["B"]; !ok && !isClient {
			conn.timestamps["B"] = ts
			conn.ttls["server"] = ttl
			return nil
		}
	}

	// The two client points read a Handshake packet only, and every other long-header type
	// fills neither of them.
	// `ja4plus/fingerprinters/ja4l.py:580-581` states the rule.
	if !parser.IsQUICHandshakePacket(packet) {
		return nil
	}

	// The server sends one to five Handshake packets. The client measurement starts at the
	// last of them, so every server packet moves point C until point D fills.
	// The dissector sets point C once, at the first of them (`wireshark/source/packet-ja4.c:1454-1458`),
	// and Zeek sets it at the last (`zeek/scripts/fingerprints/ja4l/main.zeek:239,255`). The
	// maintainer ruled on 2026-12-01 UTC, in #918, that the last one stands. #918 confirms
	// ruling #528, and a reversal acts on both.
	if _, ok := conn.timestamps["B"]; ok {
		if _, ok := conn.timestamps["D"]; !ok && !isClient {
			conn.timestamps["C"] = ts
			return nil
		}
	}

	if _, ok := conn.timestamps["C"]; ok {
		if _, ok := conn.timestamps["D"]; !ok && isClient {
			conn.timestamps["D"] = ts

			// The reference writes the server value before the client value on this frame.
			// `wireshark/source/packet-ja4.c:1471` updates `hf_ja4ls`, and
			// `wireshark/source/packet-ja4.c:1478` updates `hf_ja4l` after it.
			serverDelay := conn.timestamps["B"].Sub(conn.timestamps["A"])
			results := f.emitResult("JA4L-S", serverDelay, conn.ttls["server"], conn, ts, quicMarker)
			clientTTL := conn.ttls["client"]
			return append(results, f.emitResult("JA4L-C", ts.Sub(conn.timestamps["C"]), clientTTL, conn, ts, quicMarker)...)
		}
	}

	return nil
}

func (f *JA4LFingerprinter) normalizeKey(proto, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (string, string) {
	// The key holds the protocol token, and a caller of CleanupConnection chooses the
	// spelling of it. One case for every token keeps the write and the removal in step.
	proto = strings.ToLower(proto)

	ip1, port1, ip2, port2 := srcIP, srcPort, dstIP, dstPort
	forward := ip1 < ip2 || (ip1 == ip2 && port1 < port2)
	if !forward {
		ip1, port1, ip2, port2 = dstIP, dstPort, srcIP, srcPort
	}
	connKey := fmt.Sprintf("%s_%s:%d_%s:%d", proto, ip1, port1, ip2, port2)
	direction := "forward"
	if !forward {
		direction = "reverse"
	}
	return connKey, direction
}

func (f *JA4LFingerprinter) getOrCreateConn(connKey, direction, proto string) *connState {
	conn, exists := f.connections[connKey]
	if !exists {
		conn = &connState{
			timestamps: make(map[string]time.Time),
			ttls:       make(map[string]uint8),
			isns:       make(map[string]uint32),
			direction:  direction,
			connKey:    connKey,
			proto:      proto,
		}
		f.connections[connKey] = conn
	}
	return conn
}

// report fixes the endpoints that every result of this connection carries.
// The first packet of the connection sets them, and a later packet does not move them.
// It returns true when it set them, so that the caller indexes the reported key once.
func (c *connState) report(srcIP string, srcPort uint16, dstIP string, dstPort uint16) bool {
	if c.reportedSrcIP != "" {
		return false
	}

	c.reportedSrcIP = srcIP
	c.reportedDstIP = dstIP
	c.reportedSrcPort = srcPort
	c.reportedDstPort = dstPort

	return true
}

// indexReported records the reported key of the connection, so that CleanupConnection
// reaches the grouping key from the address pair a FingerprintResult carries.
// The two keys hold one value for a connection that no tunnel carries.
// FR-gaps-14c states the rule.
func (f *JA4LFingerprinter) indexReported(conn *connState) {
	reportedKey, _ := f.normalizeKey(conn.proto,
		conn.reportedSrcIP, conn.reportedSrcPort, conn.reportedDstIP, conn.reportedDstPort)
	f.groupingKeys[reportedKey] = conn.connKey
}

func (f *JA4LFingerprinter) emitResult(label string, diff time.Duration, ttl uint8, conn *connState, ts time.Time, third string) []FingerprintResult {
	// JA4L reports one-way latency, so the value is half the time between the two
	// measurement points.
	// `docs/specs/foxio/JA4L.md` R6 states the rule. R6 cites four FoxIO reference
	// implementations that each divide by 2.
	// The two integer references truncate the half toward zero. Go integer division
	// truncates the same way. Issue #166 holds the reading.
	// An interval of 0 or 1 microsecond therefore writes 0, as each FoxIO implementation
	// does. Issue #809 removed a floor of 1 that no FoxIO source states.
	latencyUS := int(diff.Microseconds()) / latencyDivisor

	// An interval below zero keeps the value 1 that this library wrote before #809.
	// No FoxIO source states that value. The FoxIO implementations disagree on an interval
	// below zero, so a change to it waits for a ruling. Issue #253 records the
	// disagreement.
	if diff < 0 {
		latencyUS = 1
	}
	fingerprint := fmt.Sprintf("%s=%d_%d", label, latencyUS, ttl)

	// The third part is the marker of an HTTP or QUIC connection, or the latency between two
	// application points of any other TCP connection.
	fingerprint = fmt.Sprintf("%s_%s", fingerprint, third)

	result := FingerprintResult{
		Fingerprint: fingerprint,
		Type:        "ja4l",
		SrcIP:       conn.reportedSrcIP,
		DstIP:       conn.reportedDstIP,
		SrcPort:     conn.reportedSrcPort,
		DstPort:     conn.reportedDstPort,
		Timestamp:   ts,
	}
	return []FingerprintResult{result}
}

// Reset clears the connection table.
// The fingerprinter keeps no result, because ProcessPacket returns each result to the
// caller. Issue #25 removed the results slice, which grew without a bound.
func (f *JA4LFingerprinter) Reset() {
	f.ensure()

	f.connections = make(map[string]*connState)
	f.groupingKeys = make(map[string]string)
	f.keys.reset()
}

// dropConnection removes every table entry that one grouping key holds.
//
// A caller that names the grouping key cannot name the reported key, so this method reads the
// reported pair from the connection itself. Without that read an eviction removes the
// connection and leaves the index entry, and one entry then leaks for every tunneled
// connection. Issue #565 names that trap, and issue #193 records the same leak on the removal
// path of a caller.
//
// One connection writes one index entry, because `report` fixes the reported pair on the first
// packet and the caller indexes that pair once. So the read above reaches every index entry the
// connection holds.
func (f *JA4LFingerprinter) dropConnection(connKey string) {
	if conn, held := f.connections[connKey]; held {
		indexedKey, _ := f.normalizeKey(conn.proto,
			conn.reportedSrcIP, conn.reportedSrcPort, conn.reportedDstIP, conn.reportedDstPort)
		delete(f.groupingKeys, indexedKey)
	}

	delete(f.connections, connKey)
	f.keys.remove(connKey)
}

// openConnection records one packet of the connection, and it holds the two bounds.
// The removal path of this fingerprinter reaches the connection table and the index, so an
// eviction removes both.
func (f *JA4LFingerprinter) openConnection(connKey string, now time.Time) {
	f.keys.admit(connKey, now,
		maxJA4LConnections, ja4lConnectionAge, ja4lEvictionInterval, f.dropConnection)
}

// CleanupConnection removes internal state for the given connection.
// The caller names the address pair that a FingerprintResult carries, which is the
// reported key. A tunneled connection groups under the inner address pair, so this method
// reads the grouping key from the reported key first.
// JA4L normalizes keys lexicographically by IP then port.
func (f *JA4LFingerprinter) CleanupConnection(srcIP string, srcPort uint16, dstIP string, dstPort uint16, proto string) {
	f.ensure()

	reportedKey, _ := f.normalizeKey(proto, srcIP, srcPort, dstIP, dstPort)

	// A caller that names the grouping key reaches no index entry, and the key it gave
	// removes the connection directly. `ja4plus/fingerprinters/ja4l.py:216` falls back the
	// same way.
	connKey, indexed := f.groupingKeys[reportedKey]
	if !indexed {
		connKey = reportedKey
	}

	delete(f.groupingKeys, reportedKey)
	f.dropConnection(connKey)
}

// CalculateDistance estimates physical distance in miles from one-way latency.
// Uses speed of light in fiber optic cable (0.128 miles/us).
// propagationFactor accounts for non-direct routing (default 1.6).
func CalculateDistance(latencyUS int, propagationFactor float64) float64 {
	if propagationFactor <= 0 {
		propagationFactor = 1.6
	}
	return (float64(latencyUS) * 0.128) / propagationFactor
}

// CalculateDistanceKm estimates physical distance in kilometers from one-way latency.
// Uses speed of light in fiber optic cable (0.206 km/us).
func CalculateDistanceKm(latencyUS int, propagationFactor float64) float64 {
	if propagationFactor <= 0 {
		propagationFactor = 1.6
	}
	return (float64(latencyUS) * 0.206) / propagationFactor
}

// EstimateOS estimates the operating system based on observed TTL value.
func EstimateOS(ttl uint8) string {
	if ttl <= 64 {
		return "Mac, Linux, Phone, or IoT device (initial TTL: 64)"
	} else if ttl <= 128 {
		return "Windows (initial TTL: 128)"
	}
	return "Cisco, F5, or Networking Device (initial TTL: 255)"
}

// EstimateHopCount estimates the number of network hops based on observed TTL.
func EstimateHopCount(ttl uint8) int {
	if ttl <= 64 {
		return 64 - int(ttl)
	} else if ttl <= 128 {
		return 128 - int(ttl)
	}
	return 255 - int(ttl)
}
