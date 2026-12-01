# JA4L — transcription of `JA4L.png`

This page transcribes one FoxIO image as numbered rules. **The page records what each
source states. The page decides no value.** `.claude/rules/rulings.md` states who rules.

`docs/specs/foxio/README.md` holds the inventory, the pinned commit and the rule that
states how to read a citation.

## The source

| Fact | Value |
|---|---|
| Image | <https://github.com/FoxIO-LLC/ja4/blob/aaf2113031b76e98642355b69bf83799c3e6b9af/technical_details/JA4L.png> |
| Pinned commit | `aaf2113031b76e98642355b69bf83799c3e6b9af` |
| Retrieval date | 2026-08-11 |

**This page reproduces no image.** The link above reaches it.

A citation names a path in the FoxIO repository at the pinned commit. **Join it to
`testdata/foxio/reference/`.** Read `zeek/scripts/fingerprints/ja4l/main.zeek:133` as line 133 of
`testdata/foxio/reference/zeek/scripts/fingerprints/ja4l/main.zeek`. `docs/specs/foxio/README.md` states the
rule, and it names each path that the rule does not cover.

## What the image does not specify

The image titles itself `JA4L: Light Distance/Location Fingerprint`. It states one client
rule per part and it states no server rule. **No image specifies JA4LS.**
`docs/specs/features/12-ja4ls.md` builds JA4LS from the reference implementations for that
reason, and `docs/specs/features/11-foxio-reference.md` records the same measurement.

The four reference implementations each publish a JA4LS value. R25 to R28 hold those
readings.

## The rules

### The schema

- **R1** — The image titles itself `JA4L: Light Distance/Location Fingerprint`. The image
  alone states this rule.
- **R2** — The image holds the example value `JA4L=5191_42_45014`. The image alone states
  this rule.
- **R3** — A value holds three parts, which the image labels `a`, `b` and `c`. The image
  alone states this rule.
- **R4** — An underscore separates one part from the next part. Zeek holds
  `option delimiter: string = "_";` at `zeek/scripts/fingerprints/config.zeek:4` and writes it at
  `zeek/scripts/fingerprints/ja4l/main.zeek:134`. Wireshark writes the format `"%d_%d_%d"` at
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1384`. Python writes `f"{diff}_{ttl}"` at
  `python/ja4.py:172`.

### Part a — the one-way latency

- **R5** — Part a holds the one-way TCP latency in microseconds, which the image labels
  `One-way TCP latency in µs (1ms = 1,000µs)`. Zeek computes it at
  `zeek/scripts/fingerprints/ja4l/main.zeek:126`. Wireshark computes it at
  `wireshark/source/packet-ja4.c:1375`. Rust computes it at
  `rust/ja4/src/time/tcp.rs:179`. Python computes it at `python/ja4.py:171`.
- **R6** — Part a is half of the measured interval, because one measurement covers a round
  trip. Zeek divides by `2.0` at `zeek/scripts/fingerprints/ja4l/main.zeek:126`. Wireshark divides by `2` at
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1354`. Rust divides by `2` at
  `rust/ja4/src/time/tcp.rs:179`. Python writes `(dt2 - dt1) // timedelta(microseconds=2)` at
  `python/common.py:184`. At `27f0cbf9` Python wrote `int((dt2-dt1).microseconds/2)`, which dropped each whole second. Issue #253 recorded that defect, and `16b96d95` repaired it.
- **R7** — On a TCP connection, part a of JA4L measures the ACK against the SYN-ACK. Zeek
  writes `(c$fp$ja4l$ack - c$fp$ja4l$synack) / 2.0` at `zeek/scripts/fingerprints/ja4l/main.zeek:126`.
  Wireshark measures `timestamp_C` against `timestamp_B` at
  `wireshark/source/packet-ja4.c:1406`. Rust measures `t_c` against `t_b` at
  `rust/ja4/src/time/tcp.rs:179`. Python measures `C` against `B` at `python/ja4.py:171`.
- **R8** — On a QUIC connection, part a of JA4L measures the client handshake packet
  against the last server handshake packet. Zeek writes
  `(c$fp$ja4l$client_handshake - c$fp$ja4l$server_handshake) / 2.0` at
  `zeek/scripts/fingerprints/ja4l/main.zeek:242`. Wireshark measures `timestamp_D` against `timestamp_C` at
  `wireshark/source/packet-ja4.c:1473`. Rust measures `t_d` against `t_c` at
  `rust/ja4/src/time/udp.rs:230`. Python measures `D` against `C` at `python/ja4.py:175`.
  **The reference split on point C is ruled.** Zeek sets `server_handshake` on every server
  Handshake packet at `zeek/scripts/fingerprints/ja4l/main.zeek:255`. Zeek returns at
  `zeek/scripts/fingerprints/ja4l/main.zeek:239` once `client_handshake` holds a value. So Zeek
  holds the last server Handshake packet before the client Handshake packet. The Wireshark dissector
  sets `timestamp_C` only while it is zero, at `wireshark/source/packet-ja4.c:1454-1458`, so it
  holds the first. **The maintainer ruled on 2026-12-01 UTC, in #918, that point C is the last
  server Handshake packet.** #918 confirms ruling #528 of 2026-08-14 for both repositories.
  The library follows Zeek, Rust and Python, and
  `TestJA4LMovesTheQUICClientPointToTheLastServerPacket` holds the rule. A reversal acts on
  #918 and on #528 together. Crank-Git/ja4plus#814 holds the port half.
- **R9** — Zeek writes no JA4L value when the interval is negative. Zeek returns at
  `zeek/scripts/fingerprints/ja4l/main.zeek:131`, and reports an error at `zeek/scripts/fingerprints/ja4l/main.zeek:129`.
- **R10** — Zeek states that JA4L cannot work when the packets arrive out of order. Zeek
  holds the comment `# NOTE: JA4L can not work when traffic is out of order` at
  `zeek/scripts/fingerprints/ja4l/main.zeek:7`.

### Part b — the observed TTL

- **R11** — Part b holds the observed TTL, which the image labels `Observed TTL`. Zeek
  writes `c$fp$ja4l$ttl_c` at `zeek/scripts/fingerprints/ja4l/main.zeek:135`. Wireshark writes
  `conn->client_ttl` at `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1385`. Rust writes `client_ttl` at
  `rust/ja4/src/time/tcp.rs:188`. Python writes `conn['client_ttl']` at
  `python/ja4.py:170`.
- **R12** — Part b of JA4L holds the TTL of the client SYN. Zeek reads `rp$ip$ttl` in
  `new_connection` at `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:92`. Wireshark stores `curr_ttl` on the SYN at
  `wireshark/source/packet-ja4.c:1293`. Rust reads the TTL on the SYN at
  `rust/ja4/src/time/tcp.rs:216`.
- **R13** — Part b holds the value the packet carries, and no implementation subtracts it
  from an initial TTL. Zeek writes the field unchanged at `zeek/scripts/fingerprints/ja4l/main.zeek:135`. Rust
  writes the field unchanged at `rust/ja4/src/time/tcp.rs:188`.

### Part c — the application handshake latency

- **R14** — Part c holds the one-way application handshake latency, which the image labels
  `One-way application handshake latency`. Zeek appends it at
  `zeek/scripts/fingerprints/ja4l/main.zeek:162`. Wireshark writes it at
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1385`.
- **R15** — Part c of JA4L measures the first client data packet after the server hello.
  Zeek writes `(c$fp$ja4l$first_client_data - c$fp$ja4l$server_hello) / 2.0` at
  `zeek/scripts/fingerprints/ja4l/main.zeek:154`. Wireshark measures `timestamp_F` against `timestamp_E` at
  `wireshark/source/packet-ja4.c:1407`.
- **R16** — Zeek waits for a packet that carries data, and skips a bare ACK. Zeek tests
  `rp$tcp$dl == 0` at `zeek/scripts/fingerprints/ja4l/main.zeek:148`. Wireshark tests `tcp_len > 0` at
  `wireshark/source/packet-ja4.c:1341`.

### What the image alone states

- **R17** — The image states four initial TTL groups: `Initial TTL 64   - Mac, Linux,
  Phones, IoT`, `Initial TTL 128 - Windows`, `Initial TTL 255 - Cisco, F5, Networking
  Devices`, and `Estimated Hop Count = Estimated Initial TTL - Observed TTL`. The image
  alone states this rule.
- **R18** — No reference implementation writes an estimated hop count into a JA4L value.
  Python defines `hops` at `python/ja4.py:140` and calls it nowhere in that file. That
  definition holds `initial_ttl = 64` at `python/ja4.py:142`, and the image states 64. At `27f0cbf9` it held `initial_ttl = 54`.
- **R19** — The image states the distance formula `D = jc/p`, where `D = Distance`,
  `j = JA4L_a (or delta between JA4L_a and JA4L_c in the case of VPNs)`,
  `c = Speed of light per µs in fiber (0.128 miles or 0.206 km per µs)` and
  `p = Propagation delay factor`. The image alone states this rule.
- **R20** — The image states one propagation delay factor per hop count. The image alone
  states this rule.

  | Hop Count | Propagation Delay Factor |
  |---|---|
  | `<=21` | `1.5` |
  | `22` | `1.6` |
  | `23` | `1.7` |
  | `24` | `1.8` |
  | `25` | `1.9` |
  | `>=26` | `2.0` |

- **R21** — The image states the worked example `5191x0.128/1.6 = 415 miles (distance of
  VPN exit node from server)`, `45014-5191 = 39823µs (delta between client and VPN exit
  node)` and `39823x0.128/1.6 = 3,185 miles (distance of client from VPN exit node)`. The
  image alone states this rule.
- **R22** — No reference implementation computes a distance. The image states the formula
  for a reader, and Zeek, Wireshark, Rust and Python each write only the parts that R5, R11
  and R14 name. Zeek writes the whole value at `zeek/scripts/fingerprints/ja4l/main.zeek:133`.

### What the implementations add

- **R23** — Zeek and Wireshark publish a JA4L delta value that the image does not state.
  Zeek writes `ja4l_delta` at `zeek/scripts/fingerprints/ja4l/main.zeek:270`. Wireshark registers
  `ja4.ja4l_delta` at `wireshark/source/packet-ja4.c:1763` and writes it at
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1391`.
- **R24** — The JA4L delta is the ratio of the application handshake interval to the
  transport handshake interval. Zeek writes
  `(c$fp$ja4l$first_client_data - c$fp$ja4l$server_hello) / client_denom` at
  `zeek/scripts/fingerprints/ja4l/main.zeek:270`. Wireshark writes `(double)latency2.nsecs / (double)latency.nsecs`
  at `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1389`.

### What each implementation states about JA4LS

**No image specifies JA4LS.** These rules record the implementations, and they replace no
image.

- **R25** — Every reference implementation publishes a JA4LS value. Zeek writes `ja4ls` at
  `zeek/scripts/fingerprints/ja4l/main.zeek:61`. Wireshark registers `ja4.ja4ls` at
  `wireshark/source/packet-ja4.c:1764`. Rust writes `ja4l_s` at `rust/ja4/src/time.rs:21`.
  Python writes `JA4L-S` at `python/ja4.py:168`.
- **R26** — Part a of JA4LS measures the SYN-ACK against the SYN on a TCP connection. Zeek
  writes `(c$fp$ja4l$synack - c$fp$ja4l$syn) / 2.0` at `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:150`.
  Wireshark measures `timestamp_B` against `timestamp_A` at
  `wireshark/source/packet-ja4.c:1392`. Rust measures `t_b` against `t_a` at
  `rust/ja4/src/time/tcp.rs:182`. Python measures `A` against `B` at `python/ja4.py:166`.
- **R27** — Part b of JA4LS holds the TTL of the server SYN-ACK. Zeek reads it at
  `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:144`. Wireshark stores `conn->server_ttl` at
  `wireshark/source/packet-ja4.c:1307`. Rust reads the TTL on the SYN-ACK at
  `rust/ja4/src/time/tcp.rs:217`.
- **R28** — Part c of JA4LS measures the server hello against the client hello. Zeek writes
  `(c$fp$ja4l$server_hello - c$fp$ja4l$client_hello) / 2.0` at `zeek/scripts/fingerprints/ja4l/main.zeek:185`.
  Wireshark measures `timestamp_E` against `timestamp_D` at
  `wireshark/source/packet-ja4.c:1393`.

### Reference splits

- **R29** — **Reference split.** Zeek and Wireshark write three parts, and Rust and Python
  write two parts. Zeek appends part c at `zeek/scripts/fingerprints/ja4l/main.zeek:162`. Wireshark writes three
  parts at `testdata/foxio/reference/wireshark/source/packet-ja4.c:1413`. Rust writes two parts at
  `rust/ja4/src/time/tcp.rs:188`. Python writes two parts at `python/ja4.py:172`.
  **The maintainer ruled on 2026-12-01 UTC in #888 that this library follows Wireshark and
  writes the third part, and R38 states the rule.** Issue #127 holds the earlier ruling, which
  declined part c on a TCP connection.
- **R30** — **Reference split.** Wireshark writes the literal `tcp` in the third position
  on an HTTP connection, and Zeek writes no such marker. Wireshark writes the format
  `"%d_%d_tcp"` at `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1348` and at
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1354`. Zeek writes part c only as a latency, at
  `zeek/scripts/fingerprints/ja4l/main.zeek:162`. **The maintainer ruled on 2026-12-01 UTC in
  #888 that this library follows Wireshark, and R38 states the rule.** Issue #127 holds the
  earlier ruling, which declined the `tcp` literal.
- **R31** — **Reference split.** The four implementations write three different third parts
  on a QUIC connection. Zeek writes `"q"` at `zeek/scripts/fingerprints/ja4l/main.zeek:234` and at
  `zeek/scripts/fingerprints/ja4l/main.zeek:253`. Wireshark writes the format `"%d_%d_quic"` at
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1441` and at `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1447`. Rust
  writes no marker at `rust/ja4/src/time/udp.rs:239`. Python writes no marker at
  `python/ja4.py:176`. **Issue #127 holds the question.**
- **R32** — **Reference split.** Zeek and Rust read the IPv6 hop limit as the observed TTL,
  and Wireshark reads no IPv6 field. Zeek reads `rp$ip6$hlim` at `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:94`.
  Rust reads `ipv6.hlim` at `rust/ja4/src/time.rs:66`. Wireshark reads only `ip.ttl` at
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1218`. **Issue #128 holds the question.**
- **R33** — **Reference split.** The four implementations fill the client measurement point
  `C` from three different packets, and only Python moves the point after it fills it.
  **The maintainer ruled on 2026-12-01 UTC in #896 that this library fills `C` from the bare
  ACK alone and never moves the point, as Wireshark does.** Ruling #196 is reversed, and the
  Python rule below is a record and no longer a behavior of this library.
    - Python fills `C` from every packet that carries `ACK`, carries no `SYN`, and holds the
      relative sequence number `1` and the relative acknowledgment number `1`. A payload
      does not bar the packet. Python reads the condition at `python/ja4.py:561`.
      `python/common.py:101` omits `C` from the fields that it declines to update, so a
      later packet replaces the point. `python/common.py:111` stops the point once `D`
      fills, which reaches a QUIC connection alone.
    - Wireshark fills `C` from a bare ACK alone, and the point never moves. Wireshark tests
      `(tcp_flags == 0x010) && (tcp_len == 0)` at `wireshark/source/packet-ja4.c:1323`, and
      it tests `nstime_is_zero(&conn->timestamp_C)` with `(seq == 1) && (ack == 1)` at
      `wireshark/source/packet-ja4.c:1332`.
    - Rust fills `C` from the first packet that carries `ACK` and carries no `SYN`. It reads
      no sequence number and no payload. Rust maps the flags at
      `rust/ja4/src/time/tcp.rs:218`, and it reaches the terminal state `Done` at
      `rust/ja4/src/time/tcp.rs:145`, so the point never moves.
    - Zeek fills `C` from the second packet that the originator sends. Zeek reads
      `threshold == 2` at `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:104`, and the event fires once.
- **R34** — **The two FoxIO vector sets state two different values for one stream.** On
  stream 0 of `badcurveball.pcap` the per-stream vector holds `JA4L-C` as `2181_64`, and the
  per-packet vector holds `ja4.ja4l` as `2177_64_114797` on frame 9. The capture sends the
  bare ACK at `+0.005918s` and the Client Hello at `+0.005925s`, and the SYN-ACK arrives at
  `+0.001563s`. The bare ACK gives `2177` and the Client Hello gives `2181`. Python fills
  the point from the Client Hello at `python/ja4.py:561`, and Wireshark bars a
  payload-bearing packet at `wireshark/source/packet-ja4.c:1323`. **R33 states why the two
  sets disagree.** The maintainer ruled on 2026-12-01 UTC in #896 that this library writes
  the per-packet value, `2177`, and the per-stream comparison is a registered deviation.
- **R35** — **The two FoxIO vector sets state two different part counts for one QUIC
  connection.** The per-stream set writes two parts, and the per-packet set writes three
  parts with the marker `quic`. Two pairs separate the part count alone, because the latency
  and the TTL agree in each pair.
    - On stream 36 of `ssh2.pcapng` the per-stream vector holds `JA4L-C` as `169_128` and
      `JA4L-S` as `5389_57`. On frame 1147 the per-packet vector holds `ja4.ja4l` as
      `169_128_quic` and `ja4.ja4ls` as `5389_57_quic`.
    - On stream 22 of `tls3.pcapng` the per-stream vector holds `JA4L-C` as `336_128`. On
      frame 162 the per-packet vector holds `ja4.ja4l` as `336_128_quic`.
  R31 records the source split that produces the two sets. Python writes no marker at
  `python/ja4.py:176`, and it produces the per-stream set. Wireshark writes the format
  `"%d_%d_quic"` at `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1441`, and it produces the per-packet set.
  **One library value reaches one set, so the two sets cannot both match.** The measurement
  reads `epic/48-parity-tls-latency` at `887ab53` with the corpus present. The marker moves
  the library value on 16 per-packet comparisons and on 16 per-stream comparisons, across 3
  captures. It closes 2 per-packet comparisons. It opens 13 per-stream comparisons that match
  exactly today.
  The per-stream set reports 744 matches and 457 deviations without the marker, and 731
  matches and 470 deviations with it. The per-packet set reports 332 matches and 833
  deviations without it, and 334 matches and 831 deviations with it. **Two rulings point
  opposite ways, so issue #197 holds the question and the maintainer rules.** Issue #127
  writes the marker on a QUIC connection. Round 15 of the `## Changelog` of
  `docs/specs/spec.md` follows the per-stream set where the two sets disagree, and it states
  that the ruling knowingly gives up the per-packet vector.
- **R36** — **Reference split. The maintainer ruled it on 2026-08-14.** Wireshark tests the
  whole TCP flag byte for equality, and the other three implementations test the SYN bit.
  Wireshark tests `tcp_flags == 0x02` at `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1266`, and it tests
  `tcp_flags == 0x012` at `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1279`. Python tests
  `(flags & TCP_FLAGS['SYN']) and not (flags & TCP_FLAGS['ACK'])` at `python/ja4.py:554`.
  Zeek tests `(rp$tcp$flags & TH_SYN) == 0 || (rp$tcp$flags & TH_ACK) == TH_ACK` at
  `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4l/main.zeek:85`. Rust reads the two flags as separate fields. It reads
  `tcp.flags.ack` at `rust/ja4/src/time/tcp.rs:213`, and it reads `tcp.flags.syn` at
  `rust/ja4/src/time/tcp.rs:214`. **Each Wireshark
  test reads the whole byte, so a SYN that carries one more flag bit reaches no branch.**
  The dissector then fills no connection record, and it publishes no JA4L value.
  `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1266` is one line, and JA4T and JA4L both read it. **The
  maintainer ruled that the SYN bit test of ruling #126 reaches JA4L, and not JA4T alone.**
  Two captures of the corpus open a connection with such a SYN, and they are
  `gre-sample.pcap` and `macos_tcp_flags.pcap`. `testdata/deviations.json` declined 6
  per-packet values under ruling #126 for that reason. All 6 entries left the register on
  2026-12-01 UTC, because ruling #888 makes the library write no value on a SYN-ACK frame. **Issue #543 holds the ruling
  and the reversal path.** **The maintainer ruled on 2026-12-01 UTC, under #890, that ruling #543 stands.**
  The two Wireshark tests above read the frozen record. The dissector at `aaf2113` drops the
  congestion bits at `wireshark/source/packet-ja4.c:1284`, and it tests
  `(tcp_flags & 0x012) == 0x002` at `wireshark/source/packet-ja4.c:1287` and
  `(tcp_flags & 0x012) == 0x012` at `wireshark/source/packet-ja4.c:1300`. The library reads the
  SYN bit and the ACK bit, so no fingerprint value moves.
- **R37** — **The maintainer ruled on 2026-11-30 UTC that part b reads the TTL of the innermost IP layer.** FoxIO `aaf21130` changed Zeek to read the inner header. `zeek/scripts/fingerprints/ja4l/main.zeek:83` states that `get_current_packet_header()` carries the tunnel TTL, and `zeek/scripts/fingerprints/ja4l/main.zeek:95` reads `pkt$ttl` from `connection_SYN_packet`, which the inner headers build. The baseline `zeek/testing/Baseline/tests.ja4-conn-geneve/output` holds `125000_60` for JA4L-S and `62500_50` for JA4L-C on the Geneve capture that FoxIO `aaf21130` adds. The Wireshark dissector reports no JA4L value in a tunnel, so Zeek decides. The library wrote the outer TTL `200` until this ruling. `testdata/deviations.json` registers the 2 per-stream values of `gre-sample.pcap`, because the Python vector holds the outer TTL there. **Issue #873 holds the ruling and the reversal path**, and Crank-Git/ja4plus#813 holds the other half.
- **R38** — **The maintainer ruled on 2026-12-01 UTC that JA4L and JA4LS follow the Wireshark
  dissector on a TCP connection.** `wireshark/source/packet-ja4.c:1338-1417` states the rule.
  The Zeek package decides nothing here, because the two disagree. Zeek writes a third part
  on a TLS connection alone, at `zeek/scripts/fingerprints/ja4l/main.zeek:192` and
  `zeek/scripts/fingerprints/ja4l/main.zeek:161`, it writes `q` on QUIC at
  `zeek/scripts/fingerprints/ja4l/main.zeek:234`, and it writes each value once at the end of
  the connection. Ruling #127 declined part c on a TCP connection, and #888 reverses it.
    - The bare ACK fills point C. The packet holds the flags `ACK` alone, with the three
      congestion bits cleared, no payload, the relative sequence number `1` and the relative
      acknowledgment number `1`. Wireshark tests the packet at
      `wireshark/source/packet-ja4.c:1323` and at `:1332`.
    - A packet that carries a payload reads the roles that the SYN fixed. Point D is the first
      client packet with a payload after point C, point E is the first server packet with a
      payload after point D, and point F is the next client packet with a payload after point
      E. Wireshark requires a time-to-live of the client and of the server before it reads a
      payload packet, and it tests it at `wireshark/source/packet-ja4.c:1345`.
    - Both values land on frame F. Part a of JA4LS measures point B against point A. Part a of
      JA4L measures point C against point B. The third part of JA4LS is half of the interval
      between point D and point E, and the third part of JA4L is half of the interval between
      point E and point F. Wireshark writes the two values at
      `wireshark/source/packet-ja4.c:1391-1417`, and `half_latency_us` at
      `wireshark/source/packet-ja4.c:283` reads the seconds and the microseconds.
    - A server packet at frame E that the dissector reads as HTTP writes both values on its own
      frame, and the third part is the literal `tcp`. Wireshark tests `proto_find_first_finfo(tree,
      proto_http)` at `wireshark/source/packet-ja4.c:1355`. The plugin primes the request
      fields alone, so the item exists for a request and for no response. Frame 6 of
      `https-connect.pcap` holds an HTTP response, and the per-packet vector writes no value
      there. It writes the value on frame 8, which holds the Client Hello.
    - The SYN-ACK frame and the bare ACK frame write no value. The library wrote the two-part
      value there until ruling #888.
    - The frozen per-stream record holds the two-part value that `python/ja4.py` writes, and
      the record holds a value on a connection that has no frame F. `testdata/deviations.json`
      registers each such per-stream comparison under #888. Crank-Git/ja4plus#826 holds the
      port half, and issue #888 is the reversal path.
- **R39** — **The maintainer ruled on 2026-12-01 UTC in #919 that part b reads the time-to-live of the opening SYN for the client and of the first SYN-ACK for the server.** A retransmitted SYN or SYN-ACK does not change the value. Reading: the Zeek package keeps the first at `zeek/scripts/fingerprints/ja4l/main.zeek:91-95` and `zeek/scripts/fingerprints/ja4l/main.zeek:100-104`. The dissector keeps the last. `wireshark/source/packet-ja4.c:1293` and `wireshark/source/packet-ja4.c:1307` overwrite the stored value on each repeat. The two references split. The maintainer chose the Zeek reading, which matches the opening-SYN ruling of #890. The library already kept the first value, so no fingerprint moves. `TestJA4LKeepsTheTimeToLiveOfTheFirstSYN` and `TestJA4LKeepsTheTimeToLiveOfTheFirstSYNACK` in `ja4l_first_ttl_test.go` hold the rule. Issue #919 holds the ruling and the reversal path.
- **R40** — **JA4L reads every QUIC packet of a datagram, and #927 follows the order of authority of #874 on 2026-12-01 UTC.** Reading: the dissector runs its QUIC branch once for each `quic.long.packet_type` field of a frame at `testdata/foxio/reference/wireshark/source/packet-ja4.c:1435`, and a coalesced datagram holds one such field for each packet. Zeek raises `QUIC::initial_packet` and `QUIC::handshake_packet` for each packet at `testdata/foxio/reference/zeek/scripts/fingerprints/ja4l/main.zeek:199` and `testdata/foxio/reference/zeek/scripts/fingerprints/ja4l/main.zeek:238`. The two agree, so no new ruling is needed. The library reads each packet that `SplitQUICDatagram` returns, and a length field that passes the datagram ends the read. **Issue #927 supersedes ruling #449 for this case.** `tls3.pcapng` stream 25 writes `271_128_quic`, and `ssh2.pcapng` stream 33 writes `279_128_quic`. `testdata/deviations.json` registers the per-stream comparisons of those two streams under #927, because the frozen record holds no value or a different value. `TestJA4LReadsEveryQUICPacketOfACoalescedDatagram` holds the rule. Crank-Git/ja4plus#826 holds the port half.
