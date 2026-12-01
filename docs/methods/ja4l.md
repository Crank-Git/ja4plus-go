# JA4L

**JA4L measures the client latency of one connection.** The value describes how far the
client sits from the point of capture, and it reads no content of any packet.

**One Go type writes JA4L and JA4LS.** `JA4LFingerprinter` measures both sides of one
connection, so one state table serves both. The [JA4LS](ja4ls.md) page states the server
half.

## The value

**One JA4L value holds three parts, and one underscore separates each pair of parts.** R1
to R4 of `docs/specs/foxio/JA4L.md` hold the reading, and the image example is
`JA4L=5191_42_45014`.

| Part | What it holds | Rules |
|---|---|---|
| a | The one-way latency, in microseconds. | R5 to R10 |
| b | The observed time-to-live of the client packet. | R11 to R13 |
| c | The one-way application latency of the connection. | R14 to R16, R38 |

**Part a is half of the interval between two measurement points.** R6 holds the reading.
**On a TCP connection the two points are the bare ACK of the client and the SYN-ACK of the
server**, under R7.
**On a QUIC connection they are the client handshake packet and the last server handshake
packet**, under R8.

**Part b writes the time-to-live that the packet carries, and no step subtracts it from an
initial value.** R11 to R13 hold the reading.

## Two image rules that no FoxIO implementation builds

**The image states an estimated hop count**, under R17, and the formula is
`Estimated Hop Count = Estimated Initial TTL - Observed TTL`. **R18 records that no
reference implementation writes one.**

**The image also states a distance formula and a propagation-delay factor table**, under
R19 to R21. **R22 records that no reference implementation computes a distance.**

**So this library writes neither one.** A value that no FoxIO implementation produces is a
value that no comparison can check.

## What this library emits

`JA4LFingerprinter` produces the value. `NewJA4L` builds one, and `ProcessPacket` reads one
packet. **This library exports no one-shot function for JA4L.** The method reads several
packets, and a one-shot function would export connection state that the concurrency
contract keeps unexported. The maintainer ruled that in issue #356 on 2026-08-13.

**The value carries a label, and the label separates JA4L from JA4LS.**

| Label | Which method | Which side |
|---|---|---|
| `JA4L-C` | JA4L | The client. |
| `JA4L-S` | JA4LS | The server. |

**The `Type` field holds `ja4l` for both labels.** So a caller reads the label of the value
to tell the two methods apart, and it does not read the `Type` field.

**The value writes three parts on a TCP connection, whether or not the connection carries TLS, and three on a QUIC connection.**
The maintainer ruled on 2026-12-01 UTC in #888 that this library follows the Wireshark
dissector, and R38 states the rule.

**The two values of a TCP connection land on one frame, and that frame is later than the
handshake.** The bare ACK fills point C. The first client packet with a payload fills point
D, the next server packet with a payload fills point E, and the next client packet with a
payload fills point F. **Frame F writes both values.** The third part of JA4L is half of the
interval between point E and point F, and the third part of JA4LS is half of the interval
between point D and point E. **The SYN-ACK frame and the bare ACK frame write no value.**
`applicationPoint` in `ja4l.go` holds the rule.

**A server packet at frame E that carries an HTTP request writes both values on its own
frame, and the third part is the literal `tcp`.** The dissector finds the HTTP item for a
request and for no response, so a response frame writes nothing, and the value reaches frame
F. **A request that is the first client payload packet after frame E fills point F and writes
no value, and the connection writes none afterward.** `wireshark/source/packet-ja4.c:1385-1390`
states that rule. `dissectedAsHTTP` in `ja4l.go` holds the test.

**The third part of a QUIC value holds the protocol marker `quic`.** Issue #197 holds the
reading, and `emitResult` in `ja4l.go` writes the marker.

**The latency is half of the interval, in microseconds, and an interval of 0 or 1
microsecond writes `0`.** Every FoxIO implementation writes `0` for that interval, and #809
removed the floor of 1 that this library wrote before. **An interval below zero writes `1`**,
because the FoxIO implementations disagree on it, and issue #253 records the disagreement.

### The QUIC measurement

**The fingerprinter holds four measurement points for a QUIC connection.**

| Point | What fills it |
|---|---|
| A | The first client packet. |
| B | The first server handshake packet. |
| C | The last server handshake packet before point D fills. |
| D | The first client packet after point C fills. |

**A server sends one to five handshake packets, so every server handshake packet moves
point C.** `processUDP` in `ja4l.go` holds that rule. **Point D fills both values at once**,
and the fingerprinter writes the JA4LS value from `B - A` and the JA4L value from `D - C`.

**The fingerprinter reads the direction of a QUIC flow from the UDP port alone.** A flow
whose two ports are both 443, or neither, reaches no value.

## Four questions that the FoxIO implementations split on

**The part count.** R29 records that the Zeek package and the Wireshark dissector write
three parts, and that the reference Rust and the reference Python write two. The maintainer
ruled on 2026-12-01 UTC in #888 that this library writes three parts on a TCP connection, as
the dissector does. The frozen record of the Python value stays a recorded difference.

**The protocol marker on QUIC.** R31 records four different answers.

**The IPv6 hop limit.** R32 records the split.

**Which packet fills point C.** R33 records that the four implementations differ. The
maintainer ruled on 2026-12-01 UTC in #896 that point C lands on the first bare ACK and never
moves, as the Wireshark dissector does. A later packet writes no second JA4L-C value.

## Two rulings that the maintainer made on 2026-08-14, and one that #927 superseded

**A coalesced QUIC datagram fills a point for each packet.** Ruling #449 of 2026-08-15 read
the first QUIC packet of a datagram alone. **Issue #927 superseded it for this case on
2026-12-01 UTC**, under the order of authority of #874. The Wireshark dissector runs its QUIC
branch for each packet of a frame, and Zeek raises one QUIC event for each packet, so the
library reads every packet. The Handshake packet behind an Initial packet fills its point.
Issue #927 is the reversal path, and the port half is `Crank-Git/ja4plus#826`.

**The SYN selection rule of ruling #126 reaches JA4L.** A SYN packet with a clear ACK bit
is the packet that fills point A, for JA4L as well as for JA4T.
`testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1266` is one line, and both methods read it. Issue #543 is
the reversal path. The dissector of the current pin ignores the other flag bits of a SYN, so the
register holds no entry under ruling #126 for JA4L since #888.

## Where the register records a difference

**The register keys the two vector sets differently, so JA4L reaches two key forms.** The
per-stream form is `JA4L-C`, and the per-packet form is `JA4L.1`. `testdata/deviations.json`
holds the entries, and this page states no count of them.

| Key | Rulings |
|---|---|
| `JA4L-C` | `#197`, `#361`, `#873`, `#888`, `#896` |
| `JA4L.1` | `#229`, `#528`, `#927` |

**Ruling `#873` is the maintainer's, of 2026-11-30 UTC.** JA4L reads the time-to-live of the
innermost IP layer, and the Python vector of `gre-sample.pcap` holds the outer value. Issue
#873 is the reversal path.

**Ruling `#888` is the maintainer's, of 2026-12-01 UTC.** The library
writes the value of the dissector, and the frozen per-stream record holds a different value
for the comparisons that the entries name. Each entry names the frozen record. Issue #888 is the
reversal path.

**Ruling `#896` is the maintainer's, of 2026-12-01 UTC, and it reverses ruling #196.** The
frozen per-stream record holds the second value of the Python implementation, so each entry
of #896 records a per-stream comparison where the record and this library differ.
**Ruling `#528` reached this table on 2026-08-14, and
ruling `#126` and ruling `#127` left it on 2026-12-01 UTC.** The [JA4LS](ja4ls.md) page holds the server half
of the same table.
