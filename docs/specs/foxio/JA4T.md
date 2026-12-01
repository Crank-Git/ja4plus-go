# JA4T and JA4TS — transcription of `JA4T.png`

This page transcribes one FoxIO image as numbered rules. **The page records what each
source states. The page decides no value.** `.claude/rules/rulings.md` states who rules.

`docs/specs/foxio/README.md` holds the inventory, the pinned commit and the rule that
states how to read a citation.

## The source

| Fact | Value |
|---|---|
| Image | <https://github.com/FoxIO-LLC/ja4/blob/aaf2113031b76e98642355b69bf83799c3e6b9af/technical_details/JA4T.png> |
| Pinned commit | `aaf2113031b76e98642355b69bf83799c3e6b9af` |
| Retrieval date | 2026-08-11 |

**This page reproduces no image.** The link above reaches it.

A citation names a path in the FoxIO repository at `16b96d95`, the frozen record. **Join it to
`testdata/foxio-record/reference/`.** Read `zeek/scripts/fingerprints/ja4t/main.zeek:114` as line 114 of
`testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4t/main.zeek`. `docs/specs/foxio/README.md` states the
rule, and it names each path that the rule does not cover.

## What the image specifies

The image titles itself `JA4T/S: TCP Fingerprint`, so it specifies JA4TS as well as JA4T.
`docs/specs/features/11-foxio-reference.md` records the same measurement.

**FoxIO publishes no image for JA4TScan.** The FoxIO scanner at `ja4tscan` states its rules,
and `docs/specs/features/17-active-scan.md` states what this project builds from it.

## The rules

### The schema

- **R1** — The image titles itself `JA4T/S: TCP Fingerprint`. The image alone states this
  rule.
- **R2** — The title names the server method, so the image specifies JA4TS. The image
  alone states this rule.
- **R3** — The image holds the example value `JA4T=65535_2-1-3-1-1-4_1460_8_1-2-4-8-R6`.
  The image alone states this rule.
- **R4** — A value holds five parts, which the image labels `a` to `e`. The image alone
  states this rule.
- **R5** — An underscore separates one part from the next part. Zeek holds
  `option delimiter: string = "_";` at `zeek/scripts/fingerprints/config.zeek:4` and writes it at
  `zeek/scripts/fingerprints/ja4t/main.zeek:133`. Wireshark writes the format `"%d_%s_%02d_%02d"` at
  `wireshark/source/packet-ja4.c:670`. Rust writes the format `"{}_{opts}_{mss:02}_{window_scale:02}"` at
  `rust/ja4/src/tcp.rs:143`.

### Part a — the TCP window size

- **R6** — Part a holds the TCP window size, which the image labels `TCP Window Size`.
  Zeek reads `rph$tcp$win` at `zeek/scripts/fingerprints/ja4t/main.zeek:70`. Wireshark reads
  `tcp.window_size_value` at `wireshark/source/packet-ja4.c:1257`. Rust reads
  `tcp.window_size_value` at `rust/ja4/src/tcp.rs:66`.
- **R7** — Part a holds the value the packet carries, and no implementation applies the
  window scale to it. Rust holds the comment
  `// Extract window size (raw, before scaling)` at `rust/ja4/src/tcp.rs:65`. Zeek writes
  `rph$tcp$win` unchanged at `zeek/scripts/fingerprints/ja4t/main.zeek:132`.

### Part b — the TCP options

- **R8** — Part b holds the TCP option kinds, which the image labels
  `TCP Options (in the order they are seen)`. Zeek appends each kind at
  `zeek/src/ja4t.cc:75`. Wireshark appends each `tcp.option_kind` at
  `wireshark/source/packet-ja4.c:1456`. Rust appends each `tcp.option_kind` at
  `rust/ja4/src/tcp.rs:70`.
- **R9** — A hyphen separates one option kind from the next kind. Zeek passes `"-"` at
  `zeek/scripts/fingerprints/ja4t/main.zeek:135`. Wireshark appends `"%d-"` at
  `wireshark/source/packet-ja4.c:1458`. Rust pushes `'-'` at `rust/ja4/src/tcp.rs:131`.
- **R10** — **Reference split.** Zeek writes no entry for option kind 0, and Wireshark and
  Rust write one entry for each kind 0 byte. The branch that guards the break sits at
  `zeek/src/ja4t.cc:71`, so `badcurveball.pcap` frame 1 reaches `2-1-3-1-1-8-4` in Zeek.
  Wireshark appends one entry for each `tcp.option_kind` field occurrence at
  `wireshark/source/packet-ja4.c:1456`. Rust reads that same field list at
  `rust/ja4/src/tcp.rs:70`. The same frame reaches `2-1-3-1-1-8-4-0-0` in both.
  The per-packet vector for that frame holds `65535_2-1-3-1-1-8-4-0-0_1386_6`. **Zeek is the
  single outlier, and the maintainer ruled the question on 2026-08-12. Issue #297 holds the
  ruling, and this library writes one entry for each option byte.**

### Part c — the maximum segment size

- **R11** — Part c holds the TCP maximum segment size, which the image labels
  `TCP Maximum Segment Size`. Zeek reads the option kind 2 value at
  `zeek/src/ja4t.cc:88`. Wireshark reads `tcp.options.mss_val` at
  `wireshark/source/packet-ja4.c:1461`. Rust reads `tcp.options.mss_val` at
  `rust/ja4/src/tcp.rs:77`.

### Part d — the window scale

- **R12** — Part d holds the TCP window scale, which the image labels
  `TCP Window Scale (multiplier)`. Zeek reads the option kind 3 value at
  `zeek/src/ja4t.cc:92`. Wireshark reads `tcp.options.wscale.shift` at
  `wireshark/source/packet-ja4.c:1464`. Rust reads `tcp.options.wscale.shift` at
  `rust/ja4/src/tcp.rs:82`.

### Part e — the retransmission timings

- **R13** — Part e holds the TCP retransmission timings, which the image labels
  `TCP Retransmission Timings (only on JA4TScan)`. The image alone states this rule.
- **R14** — The image example holds the part e value `1-2-4-8-R6`, so a hyphen separates
  one timing from the next timing. The image alone states this rule.
- **R15** — The image example ends part e with `R6`, so the letter `R` marks the reset
  value. The image alone states this rule.
- **R16** — Zeek and Wireshark write part e on JA4TS, and the image labels part e
  `only on JA4TScan`. Zeek writes it at `zeek/scripts/fingerprints/ja4t/main.zeek:167`, under the
  `FINGERPRINT::JA4TS_enabled` guard at `zeek/scripts/fingerprints/ja4t/main.zeek:148`. Wireshark writes it at
  `wireshark/source/packet-ja4.c:686`, reached from the JA4TS call at
  `wireshark/source/packet-ja4.c:1595`. **Issue #56 of Epic 8b owns this difference. This
  page rules nothing.**
- **R17** — Part e appears only when the connection carries more than one SYN-ACK. Zeek
  tests `|c$fp$ja4t$synack_delays| > 0` at `zeek/scripts/fingerprints/ja4t/main.zeek:165`. Wireshark tests
  `conn->syn_ack_count > 1` at `wireshark/source/packet-ja4.c:684`.
- **R18** — **Zeek writes at most ten delays, and Wireshark writes at most nine.** The two
  counts differ, and each implementation bounds a different thing.
  - Zeek bounds the list of delays. `zeek/scripts/fingerprints/ja4t/main.zeek:19` declares
    `synack_delays: vector of count &default=vector();`, and `zeek/scripts/fingerprints/ja4t/main.zeek:114`
    appends one delay for each SYN-ACK after the first. `zeek/scripts/fingerprints/ja4t/main.zeek:119` reads
    `if (|c$fp$ja4t$synack_delays| == 10) {` and returns, so the list stops at ten
    delays. Eleven SYN-ACK packets reach that bound.
  - Wireshark bounds the array of timestamps. `wireshark/source/packet-ja4.c:234` holds
    `#define MAX_SYN_ACK_TIMES 10`, and `wireshark/source/packet-ja4.c:1290` stores a
    timestamp only while `conn->syn_ack_count < MAX_SYN_ACK_TIMES`. So the array holds ten
    timestamps at most. `wireshark/source/packet-ja4.c:686` then reads
    `for (int i = 1; i < conn->syn_ack_count; i++)`, and it writes one delay for each pass.
    Ten timestamps give nine delays.
  - The two counts differ by one, because one delay needs two timestamps. Zeek counts the
    delays it appends, and Wireshark counts the timestamps it stores. A reader reproduces
    each count from the two loops alone.
  - **This page records the difference, and it settles no count.** The image states no
    count of its own. R13, R14 and R15 hold what the image states about part e, and no one
    of them states a count.
  - **#369 applied ten delays on 2026-08-13, under a delegation the maintainer widened on
    that date.** **`.claude/rules/rulings.md` now holds the widened delegation, under
    `### The widened delegation of 2026-08-13`.** That section admits a deleted FoxIO text
    specification, which ranked 3 then and ranks 4 under #874. It names that decisive case
    2. #398 landed the section on 2026-08-13, so a later reader finds the rule in the tree
    rather than in an issue.
  - **The maintainer has not confirmed the ruling, so it is provisional.** **#369 holds the
    reversal path, and it also holds the reset value past the bound.**
  - **This question leaves the narrow delegation of 2026-08-12.** The deciding source is a deleted text
    specification, so narrow condition 1 fails. One implementation departs, so narrow
    condition 2 fails. That condition names a reference split.
    `### How the two delegations relate` states the separation. It names #369 question 1 as
    the question that fails the narrow conditions and meets decisive case 2.
  - **No image addresses the part e count, so the deleted text specification outranks no
    image.** `.claude/rules/rulings.md` `### A deleted text specification, and the source ranking` states why the
    source ranking and decisive case 2 agree. It cites R13, R14, R15 and this rule as the
    measurement.
  - **This rule cites `.claude/rules/rulings.md` and the grant comment, because each one
    records a different thing.** `.claude/rules/rulings.md` records what the project
    applies. Comment 5276145707 of #108 records what the maintainer granted, in the
    maintainer's own words. **`### The widened delegation of 2026-08-13` names that comment
    as the location of the grant**, so the two citations agree.

### Which packet each method reads

- **R19** — JA4T reads the first SYN of the connection. Zeek tests
  `rph$tcp$flags != TH_SYN` at `zeek/scripts/fingerprints/ja4t/main.zeek:64`. Wireshark tests
  `tcp_flags == 0x02` at `wireshark/source/packet-ja4.c:1266`. Rust tests
  `is_initial_syn` at `rust/ja4/src/tcp.rs:61`.
- **R20** — JA4TS reads the first SYN-ACK of the connection. Zeek tests
  `rph$tcp$flags == (TH_SYN | TH_ACK)` at `zeek/scripts/fingerprints/ja4t/main.zeek:105` and stores the values
  at `zeek/scripts/fingerprints/ja4t/main.zeek:111`. Wireshark tests `tcp_flags == 0x012` at
  `wireshark/source/packet-ja4.c:1279`.
- **R21** — Rust writes no JA4TS value. Rust reads only the first SYN, as its doc comment
  states at `rust/ja4/src/tcp.rs:47`, and writes four parts at `rust/ja4/src/tcp.rs:143`.
- **R22** — Zeek stops the JA4TS measurement after 120 seconds. Zeek tests
  `ts - c$fp$ja4t$last_ts > 120000000` at `zeek/scripts/fingerprints/ja4t/main.zeek:96`. Wireshark holds no
  timeout.
- **R23** — Zeek stops the JA4TS measurement at the next packet from the originator. Zeek
  sets the threshold at `zeek/scripts/fingerprints/ja4t/main.zeek:75` and sets `synack_done` at
  `zeek/scripts/fingerprints/ja4t/main.zeek:81`. Wireshark holds no equivalent stop.

### Reference splits

- **R24** — **Reference split.** Zeek truncates each part e delay to whole seconds, and
  Wireshark rounds each delay to the nearest second. Zeek writes
  `c$fp$ja4t$synack_delays += double_to_count(ts - c$fp$ja4t$last_ts)/1000000;` at
  `zeek/scripts/fingerprints/ja4t/main.zeek:114`, and `zeek/scripts/fingerprints/ja4t/main.zeek:96` writes a 120-second timeout as
  `120000000`, so the units are microseconds. Wireshark writes
  `return (int64_t)(round(nstime_to_sec(&result)));` at
  `wireshark/source/packet-ja4.c:277`, and `wireshark/source/packet-ja4.c:687` calls it.
  A delay of 1.6 seconds reaches `1` in Zeek and `2` in Wireshark. **Issue #18 holds the
  ruling.**
- **R25** — **Reference split.** The same split covers the reset delay. Zeek writes
  `fmt("-R%d", double_to_count(c$fp$ja4t$rst_ts - c$fp$ja4t$last_ts)/1000000)` at
  `zeek/scripts/fingerprints/ja4t/main.zeek:169`. Wireshark calls the same rounding helper at
  `wireshark/source/packet-ja4.c:694`. **Issue #18 holds the ruling.**
- **R26** — The three implementations write `00` for an empty option list. Zeek writes
  `"00"` at `zeek/scripts/fingerprints/ja4t/main.zeek:137`. Wireshark writes `"00"` at
  `wireshark/source/packet-ja4.c:671`. Rust writes `opts.push_str("00");` at
  `rust/ja4/src/tcp.rs:136`. **Rust wrote an empty field at `27f0cbf9`, so this rule was a
  reference split until `16b96d95`.** Issue #125 holds the question.
- **R27** — The three implementations write a maximum segment size of zero as `00`. Zeek
  writes `fmt("%02d", ...)` at `zeek/scripts/fingerprints/ja4t/main.zeek:140`. Wireshark
  writes `"%02d"` at `wireshark/source/packet-ja4.c:670`. Rust writes `{mss:02}` at
  `rust/ja4/src/tcp.rs:143`. **Rust wrote `0` at `27f0cbf9`, so this rule was a reference
  split until `16b96d95`.** Issue #125 holds the question.
- **R28** — The three implementations write a window scale of zero as `00`. Zeek writes
  `"00"` at `zeek/scripts/fingerprints/ja4t/main.zeek:143`. Wireshark writes `"%02d"` at
  `wireshark/source/packet-ja4.c:670`. Rust writes `{window_scale:02}` at
  `rust/ja4/src/tcp.rs:143` when the window scale is zero. **Rust wrote `0` at `27f0cbf9`, so
  this rule was a reference split until `16b96d95`.** Issue #125 holds the question.
- **R29** — **Reference split.** Rust reads a SYN that also carries the ECN flags, and Zeek
  and Wireshark decline it. Rust tests only the SYN bit and the ACK bit at
  `rust/ja4/src/tcp.rs:151`, and its own test asserts `is_initial_syn(0xC2)` at
  `rust/ja4/src/tcp.rs:159`. Zeek requires `rph$tcp$flags != TH_SYN` to be false at
  `zeek/scripts/fingerprints/ja4t/main.zeek:64`. Wireshark requires `tcp_flags == 0x02` at
  `wireshark/source/packet-ja4.c:1266`. **Issue #126 holds the question.**
- **R30** — **Reference split.** Zeek reads any packet that carries the RST flag as the
  reset, and Wireshark reads only a packet whose flags equal `0x004`. Zeek tests
  `rph$tcp$flags & TH_RST != 0` at `zeek/scripts/fingerprints/ja4t/main.zeek:101`. Wireshark tests
  `tcp_flags == 0x004` at `wireshark/source/packet-ja4.c:1296`. A RST that also carries
  ACK reaches the two implementations differently. **Issue #126 holds the question.**
- **R31** — **Reference split.** An option of kind 2 or kind 3 can state a length other than
  the length its RFC states. RFC 9293 states length 4 for the maximum segment size, and
  RFC 7323 states length 3 for the window scale. The implementations read such an option in
  two ways.
  - **The Wireshark core at `v4.6.0` adds each value field only at the RFC length.** Its
    TCP dissector defines `TCPOLEN_MSS` as 4 at line 577, and `TCPOLEN_WINDOW` as 3 at
    line 578. `tcp_option_len_check` at line 5755 returns false when the two lengths
    differ. The checks at line 6115 and line 6158 then return before the core adds
    `tcp.options.mss_val` or `tcp.options.wscale.shift`. The core is no file of the corpus,
    so the link reaches it:
    <https://gitlab.com/wireshark/wireshark/-/blob/v4.6.0/epan/dissectors/packet-tcp.c#L5755>.
  - **Wireshark and Rust read those two core fields**, at
    `wireshark/source/packet-ja4.c:1461-1466` and `rust/ja4/src/tcp.rs:76-82`. So each one
    reads the segment size at length 4 alone, and the window scale at length 3 alone.
  - **Zeek reads either value from an option of any length of 2 or more.** The tests at
    `zeek/src/ja4t.cc:87` and `zeek/src/ja4t.cc:91` compare the offset with the end of the
    option region, and they do not read the option length. A segment size option of length 3
    therefore reads its second value byte from the next option.
  - Each implementation still writes the kind of the option to part b, under R8.

  **The maintainer ruled the split on 2026-10-01 UTC**, and issue #814 holds the ruling and
  is the reversal path. The library reads each value only at the RFC length, and it declines
  the Zeek reading. The port holds the same rule at lines 115-118 of its
  TCP option reader, at tag `v1.3.0` of `Crank-Git/ja4plus`:
  <https://github.com/Crank-Git/ja4plus/blob/v1.3.0/ja4plus/utils/tcp_options.py#L115-L118>.
  **No capture of the corpus holds an option of another length**, so no vector separates
  the two readings. `ja4t_test.go` holds the separating packets.

- **R32** — **Reference split. The maintainer ruled it on 2026-12-01 UTC.** The Zeek package
  reads the SYN that opened the connection alone, and the Wireshark dissector writes a value
  on every SYN. **Every citation of this rule reads the pin, and each one carries the path
  `testdata/foxio/reference/`, because the other citations of this page read the frozen
  record.** Zeek returns at `testdata/foxio/reference/zeek/scripts/fingerprints/ja4t/main.zeek:86-90`
  when the connection holds a SYN already or when the client sent a packet before the SYN.
  The script states the reason: `Only the SYN that opened the connection counts. This skips
  SYN retransmissions and connections picked up mid-stream.` The dissector keeps no such
  state. It tests each frame at `testdata/foxio/reference/wireshark/source/packet-ja4.c:1287`.
  **The library reads the opening SYN alone.** A retransmitted SYN and a connection picked up
  mid-stream write no value. The 56 dissector values of `ssh2.pcapng` that this rule declines
  are register entries under ruling #890. **A quoted SYN joins the connection it names**, and the
  maintainer narrowed split T1 of #484 so on 2026-12-01 UTC. The Zeek script reads no ICMP
  message. **Issue #890 holds the ruling and the reversal path.** The port holds the same
  rule, in `Crank-Git/ja4plus#829`.
- **R33** — **The maintainer ruled on 2026-12-01 UTC, under #890, that rulings #126 and
  #543 and FR-parity-42 stand.** R19, R29 and R30 read the frozen record, where the
  dissector tests the flags for equality. The Wireshark dissector at the pin drops the congestion
  bits at `testdata/foxio/reference/wireshark/source/packet-ja4.c:1284`. It tests a SYN at
  `testdata/foxio/reference/wireshark/source/packet-ja4.c:1287`, as
  `(tcp_flags & 0x012) == 0x002`. It tests a SYN-ACK at
  `testdata/foxio/reference/wireshark/source/packet-ja4.c:1300`, as
  `(tcp_flags & 0x012) == 0x012`. It tests a RST at
  `testdata/foxio/reference/wireshark/source/packet-ja4.c:1317`, as `tcp_flags == 0x004`.
  The library reads the SYN bit, the ACK bit and the RST bit, so no fingerprint value moves.
  **Issue #890 is the reversal path.**
