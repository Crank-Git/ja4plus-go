# JA4: TLS Client Fingerprint

This page transcribes the FoxIO image that specifies JA4. **This page records what each
source states, and it decides no value.** `.claude/rules/rulings.md` states who rules.

`docs/specs/foxio/README.md` holds the inventory, the pinned commit and the rule that
states how to read a citation.

## The source

| Fact | Value |
|---|---|
| Image | [`technical_details/JA4.png`](https://github.com/FoxIO-LLC/ja4/blob/aaf2113031b76e98642355b69bf83799c3e6b9af/technical_details/JA4.png) |
| SHA-256 | `1bd63c14b3b96c2b70bfa8e85632450c9396af9a13e274489c0cb02f2a7e9615` |
| Image title | `JA4: TLS Client Fingerprint` |
| License mark on the image | `BSD 3-Clause License` |
| Text specification at the pin | `technical_details/JA4.md`, 9153 bytes |

**This page reproduces no image.** Follow the link above to read it.

A citation names a path in the FoxIO repository at the pinned commit. **Join it to
`testdata/foxio/reference/`, except a `python/` or `rust/` path.** Such a citation on this page resolves under base 8 of that page, the frozen record `testdata/foxio-record/reference/` at `16b96d95`. Read `python/ja4.py:222` as line 222 of
`testdata/foxio-record/reference/python/ja4.py`. `docs/specs/foxio/README.md` states the rule,
and it names each path that the rule does not cover.

JA4 is the one method that holds a complete text specification at the pinned commit. The
source ranking puts the image first and the text second. A rule below cites the image
where the image states it. It cites `technical_details/JA4.md` where the image is silent.

## What the image states

The image carries one example value. It is verbatim here, and this page rewords no part of
it.

```txt
JA4=t13d1516h2_acb858a92679_e5627efa2ab1
```

The image labels the three parts `JA4_a`, `JA4_b` and `JA4_c`.

| Part | Value in the image |
|---|---|
| `JA4_a` | `t13d1516h2` |
| `JA4_b` | `acb858a92679` |
| `JA4_c` | `e5627efa2ab1` |

## The rules

- **R1** — One JA4 value holds three parts. One underscore separates each pair of parts.
  The image states this rule, and its example value shows two underscores.
  `python/ja4.py:281` corroborates.

- **R2** — Part a opens with one protocol character. The image states `Protocol, TCP = “t”
  QUIC = “q”`. `python/ja4.py:222` corroborates, and `rust/ja4/src/tls.rs:501`
  corroborates.

- **R3** — A DTLS client hello produces the protocol character `d`. **The image states no
  DTLS character.** `technical_details/JA4.md:54` states it, and
  `wireshark/source/packet-ja4.c:754` corroborates. **The maintainer ruled on 2026-12-01
  UTC, in #897, that this library reads a DTLS handshake and writes `d`.** The dissector
  reads the DTLS version from `dtls.record.version` at `wireshark/source/packet-ja4.c:1014`,
  and the record version can differ from the version of the hello. **The maintainer ruled on
  2026-12-01 UTC, in #903, that a DTLS hello without `supported_versions` writes the Protocol
  Version of the hello, and never the record version.** `technical_details/JA4.md`
  `### TLS and DTLS Version` states the rule, and the text ranks above the dissector. When the hello carries `supported_versions`, the version is the highest non-GREASE value of
  the extension, and the hello version plays no part. `technical_details/JA4.md`
  `### TLS and DTLS Version` states: "If extension 0x002b exists (supported_versions), then
  the version is the highest value in the extension." `wireshark/source/packet-ja4.c:31`
  (`#define MAX_SSL_VERSION(a, b) ((a) > (b) ? (a) : (b))`) and
  `zeek/scripts/fingerprints/ja4/helpers.zeek:106` compare the values as numbers, so the
  inverted DTLS wire values keep the numeric order. The dissector also starts the maximum at
  the record version, and Zeek starts it at zero; this library follows the text and Zeek. So
  the version characters follow the hello version, and this library differs from the dissector
  where the two fields differ. Issue #903 is the reversal path. The Zeek baseline writes `t` for the
  same capture, and `docs/specs/foxio/zeek.md` records that difference. Issue #897 is the
  reversal path.

- **R4** — Part a carries a 2-character TLS version. The image states `TLS version, 1.2 =
  “12”, 1.3 = “13”`. `python/common.py:16` corroborates.

- **R5** — The version map holds nine values. **The image states two of them.**
  `technical_details/JA4.md:60` states the full map, and
  `wireshark/source/packet-ja4.c:78` corroborates it.

- **R6** — A version the map does not hold produces `00`. **The image alone states no
  such rule.** `technical_details/JA4.md:70` states it, `rust/ja4/src/tls.rs:555`
  corroborates, and `zeek/src/ja4.cc:43` corroborates.

- **R7** — When the supported_versions extension is present, the version is the highest
  value that extension carries. **The image alone states no such rule.**
  `technical_details/JA4.md:58` states it, `python/ja4.py:267` corroborates, and
  `rust/ja4/src/tls.rs:579` corroborates.

- **R8** — The highest-value search of R7 skips a GREASE value. `python/common.py:154`
  corroborates, and `rust/ja4/src/tls.rs:580` corroborates.

- **R9** — Part a carries one SNI character. The image states `SNI, SNI = “d” (to domain),
  no SNI = “i” (to IP)`. `python/ja4.py:265` corroborates, and `rust/ja4/src/tls.rs:338`
  corroborates.

- **R10** — Part a carries the count of cipher suites, in 2 characters. The image states
  `Number of Cipher Suites`. `python/ja4.py:257` corroborates through
  `python/common.py:149`.

- **R11** — A cipher suite count above 99 produces `99`. **The image alone states no such
  rule.** `technical_details/JA4.md:78` states it, `python/common.py:141` corroborates,
  and `rust/ja4/src/tls.rs:344` corroborates.

- **R12** — The cipher suite count skips a GREASE value. **The image alone states no such
  rule.** `technical_details/JA4.md:78` states it, `python/common.py:140` corroborates,
  and `zeek/scripts/fingerprints/ja4/helpers.zeek:59` corroborates.

- **R13** — Part a carries the count of extensions, in 2 characters. The image states
  `Number of Extensions`. `python/ja4.py:231` corroborates.

- **R14** — The extension count holds the SNI extension and the ALPN extension. **The
  image alone states no such rule.** `technical_details/JA4.md:82` states it, and
  `rust/ja4/src/tls.rs:345` corroborates by counting before it removes the two.

- **R15** — The extension count skips a GREASE value. `python/ja4.py:231` corroborates,
  and `zeek/scripts/fingerprints/ja4/helpers.zeek:83` corroborates.

- **R16** — Part a ends with two ALPN characters. They are the first character and the
  last character of the first ALPN value. The image states `First ALPN value (00 if no
  ALPN)`. `python/ja4.py:156-158` corroborates, and `zeek/src/ja4.cc:77-80` corroborates.

- **R17** — No ALPN extension produces `00`. The image states it, and
  `zeek/src/ja4.cc:76` corroborates.

  **The prose also names an empty first ALPN value, and it gives the same `00`.**
  `technical_details/JA4.md:93` covers three inputs in one sentence, and this is the
  verbatim text. **R18 below cites the same line for a different rule**, because line 93
  holds two sentences and the second one states the one-character rule.

  > If there is no ALPN extension, no ALPN values, or the first ALPN value is empty, then we
  > print "00" as the value in the fingerprint.

  **So a FoxIO source does state the empty case.** `docs/specs/spec.md` R9 question 1 asked
  what an empty first ALPN value writes, and the maintainer ratified `00` on 2026-08-11 from
  the two implementations alone. This prose sentence corroborates that answer.
  `internal/parser/tls.go` writes `00` for the input. Issue #50 records the reading and
  changes no line of the behaviour.

- **R18** — **Reference split.** An ALPN value of one character produces two different
  results. The image states no rule for it. **The maintainer ruled the split on 2026-10-01
  UTC**, and issue #801 holds the ruling: the one character writes both characters, so `-`
  writes `--`. `Crank-Git/ja4plus#789` holds the port half. **The ruling of 2026-11-30 UTC
  in issue #871 supersedes that value**: a printable byte that is not alphanumeric writes
  its hex digits, so `-` writes `2d`. R19 states the rule.
  - `technical_details/JA4.md:93` states that the one character serves as both the first
    character and the last character. **That line holds two sentences, and R17 above cites
    the first one for the empty value.**
  - `zeek/src/ja4.cc:77-80` produces the same two characters, because `[0]` and `[-1]`
    reach the same character.
  - `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:552-554` produces the same two characters. It reads the
    first character of the stored value, and it reads the character at the last index, which
    is the same character. **That code sits in `ja4s_r`, so it renders JA4S and not JA4.**
    Reading 2 below states that the dissector registers no JA4 field, and it corroborates a
    JA4 rule only where it shares code with another method. **The ALPN store at
    `wireshark/source/packet-ja4.c:1046-1052` is the shared code**, because it reads the
    client field and the server field into one buffer.
  - `python/ja4.py:149-158` produces the same two characters. Its comment at
    `python/ja4.py:150` states `a single character supplies both ends`. At `27f0cbf9` FoxIO
    Python left the value at one character, so part a was one character short.
  - `rust/ja4/src/tls.rs:645` reads no last character, and `rust/ja4/src/tls.rs:353`
    then writes `0` in its place. **The ruling departs from Rust.** Wireshark also writes
    `99` for a one-character value that is not alphanumeric, at
    `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1027-1028`, and the ruling departs from that value too.

- **R19** — **Reference split.** An ALPN value whose first byte or last byte is not
  printable ASCII produces four different results.
  - `technical_details/JA4.md:95` states the first and last characters of the hexadecimal
    form of the whole first ALPN value.
  - `python/ja4.py:156-157` writes `9` for each end character that is not ASCII. At
    `27f0cbf9` it wrote `99` when the first character was above 127.
  - `rust/ja4/src/tls.rs:635-647` writes `9` for each end character that is not ASCII.
  - `testdata/foxio-record/reference/wireshark/source/packet-ja4.c:1027-1028` writes `99` when the first byte is not an
    ASCII alphanumeric character.
  - `zeek/src/ja4.cc:77-80` writes the raw first byte and the raw last byte.

  **The maintainer ruled the split on 2026-10-01 UTC**, and issue #801 holds the ruling.
  Each end byte of `0x80` or higher writes `9`, so `68 ff` writes `h9` and `ff 68` writes
  `9h`. The ruling follows FoxIO Python and Rust at `16b96d95`, and it departs from
  Wireshark and Zeek. `Crank-Git/ja4plus#789` holds the port half. **The maintainer
  confirmed the control-byte case on 2026-10-01 UTC**, and issue #801 holds the
  confirmation: an end byte below `0x20` or the byte `0x7F` writes `99`. That value is the
  `99` of `Crank-Git/ja4plus#162`, and the port takes the same rule.

  **The maintainer reversed that ruling on 2026-11-30 UTC**, and issue #871 holds the new
  ruling. The library now follows `technical_details/JA4.md:95-101`: when the first byte or
  the last byte is not ASCII alphanumeric, the field writes the high hex digit of the first
  byte and the low hex digit of the last byte. **FoxIO deleted `python/ja4.py` and
  `rust/ja4/src/tls.rs` in commit `a9fcfd21`, and commit `aaf21130` applied the text in
  `set_ja4s_alpn` of `wireshark/source/packet-ja4.c`.** So `0xba 0xad` writes `bd`, `68 ff`
  writes `6f`, and `0x20` writes `20`. The ruling of 2026-10-01 UTC is superseded, and the
  paragraph above stays as its record. `Crank-Git/ja4plus#811` holds the port half and the table of eleven
  measured inputs. The vector `tls-non-ascii-alpn.pcapng` at `16b96d95` still holds `99`, so
  the register holds four entries under ruling #871 until the pin moves.

  **The results agree on two inputs, and Reading 5 states the measurement.** FoxIO Python
  and Rust agree on every input whose first byte and last byte fall inside `0x20-0x7E`.
  Every implementation except Zeek writes `99` for an input whose two bytes fall outside
  ASCII. The FoxIO vector `python/test/testdata/tls-non-ascii-alpn.pcapng.json` reaches the
  second case, and it holds `99`.

  **The prose rule and the FoxIO vector contradict each other.** `technical_details/JA4.md:95`
  states the rule, and `technical_details/JA4.md:97-100` states four examples of it. The
  prose states `ad` for the first ALPN value `0xAB 0xCD`. **The prose states no example for
  `0xba 0xad`**, and its rule computes `bd` for that input. The FoxIO vector holds `99` for
  it.

  **No function of the bytes satisfies both values.** Each of the two inputs holds two bytes.
  Every byte of each input falls outside the alphanumeric ranges. So no rule that reads the
  bytes gives `ad` for one input and `99` for the other.

- **R20** — Part b is a SHA-256 hash of the cipher suite list. The image states `Truncated
  SHA256 hash of the Cipher Suites, sorted`. `python/ja4.py:257` corroborates through
  `python/common.py:149`, and `rust/ja4/src/tls.rs:381` corroborates.

- **R21** — The cipher suite list is sorted by hexadecimal value, in ascending order.
  `technical_details/JA4.md:118` states it, `python/common.py:147` corroborates, and
  `rust/ja4/src/tls.rs:357` corroborates.

- **R22** — Each list entry is a 4-character lower-case hexadecimal value, and a comma
  separates each pair. `technical_details/JA4.md:108` states it, and
  `rust/ja4/src/tls.rs:361` corroborates.

- **R23** — A hash part holds the first 12 characters of the SHA-256 hash. The image
  states `Truncated`, and it states no length. `technical_details/JA4.md:31` states 12,
  `python/common.py:127` corroborates, and `rust/ja4/src/lib.rs:186` corroborates.

- **R24** — An empty cipher suite list produces the zero sentinel `000000000000`. **The
  image alone states no such rule.** `technical_details/JA4.md:121` states it,
  `python/ja4.py:261` corroborates, and `zeek/scripts/fingerprints/utils/common.zeek:64` corroborates.

- **R25** — Part c is a SHA-256 hash of the extension list, then one underscore, then the
  signature algorithm list. The image states `Truncated SHA256 hash of the Extensions,
  sorted + Signature Algorithms, in the order they appear`.
  `python/ja4.py:247` corroborates.

- **R26** — The extension list of part c holds no SNI extension and no ALPN extension.
  **The image alone states no such rule.** `technical_details/JA4.md:128` states it,
  `python/common.py:145` corroborates, `rust/ja4/src/tls.rs:347` corroborates, and
  `zeek/src/ja4.cc:198` corroborates.

- **R27** — The extension list of part c is sorted by hexadecimal value.
  `technical_details/JA4.md:139` states it, and `rust/ja4/src/tls.rs:358` corroborates.

- **R28** — The signature algorithm list keeps the order of the packet, and no sort
  applies to it. The image states `in the order they appear`, and
  `rust/ja4/src/tls.rs:363` corroborates.

- **R29** — An empty signature algorithm list ends the hashed string with no underscore.
  **The image alone states no such rule.** `technical_details/JA4.md:169` states it,
  `python/ja4.py:243` corroborates, and `rust/ja4/src/tls.rs:366` corroborates.

- **R30** — An empty extension list produces the zero sentinel `000000000000`.
  `technical_details/JA4.md:176` states it, `python/ja4.py:254` corroborates, and
  `rust/ja4/src/lib.rs:184` corroborates.

- **R31** — The signature algorithm list skips a GREASE value. **The image alone states no
  such rule.** `python/common.py:213` corroborates, and `technical_details/JA4.md:40`
  states the general GREASE rule that covers it. `rust/ja4/src/tls.rs:295` and
  `testdata/foxio-record/reference/zeek/scripts/fingerprints/ja4/helpers.zeek:134-136` skip the value at `16b96d95`, and
  each one kept it at `27f0cbf9`.

## Readings this page records

A reading is a conclusion about a source. None of these carries a rule.

- **Reading 1** — **The example value in the image mixes two renderings.** The image
  labels part b `sorted`, and its part b is `acb858a92679`. The FoxIO vector
  `python/test/testdata/browsers-x509.pcapng.json:13` gives the sorted value
  `t13d1516h2_8daaf6152771_e5627efa2ab1` for the same client.
  `python/test/testdata/browsers-x509.pcapng.json:15` gives `acb858a92679` as the part b
  of `JA4_o`, which is the original-order rendering. `technical_details/JA4.md:194` and
  `technical_details/JA4.md:219` state the same two values. **The rules the image states
  are unaffected.** No implementation produces the composite value the image shows.

- **Reading 2** — **The Wireshark dissector produces no JA4 client value at the pin.**
  `wireshark/source/packet-ja4.c:1752` registers `JA4S`, `JA4X`, `JA4H`, `JA4L`, `JA4LS`,
  `JA4SSH`, `JA4T`, `JA4TS` and `JA4D`, and it registers no `JA4` field. The dissector
  therefore corroborates a JA4 rule only where it shares code with another method, as R3
  and R19 above show.

- **Reading 3** — **The image carries the mark `BSD 3-Clause License`, and every other
  image of this directory carries `Patent Pending` and `FoxIO License 1.1`.** `NOTICE`
  holds the terms. `docs/specs/features/01-licensing.md` states how this project records
  the split.

- **Reading 4** — **Every implementation reads the QUIC protocol character from the
  transport at `16b96d95`.** `python/ja4.py:222` reads the packet layer that carried the
  client hello. `rust/ja4/src/stream.rs:181` sets `is_quic_context` from a UDP packet that
  carries QUIC, and `rust/ja4/src/tls.rs:337` writes the marker from it.
  `zeek/src/ja4.cc:35-36` reads the transport protocol and the service name. At `27f0cbf9`
  Rust read the presence of the `quic_transport_parameters` extension, which
  `rust/ja4/src/tls.rs:513` numbers 57, so a TCP client hello that carries that extension
  separated Rust from the other two. That split is gone, and this page records none.

- **Reading 5** — **Neither implementation reads the ALPN byte the packet holds, and the
  tshark text form is the cause.** This reading holds FR-parity-12 of
  `docs/specs/features/08-python-parity.md`. Both implementations read the tshark field
  `tls.handshake.extensions_alpn_str`, which carries text and not bytes.
  `python/ja4.py:271` reads it as `alpn_list`, and `rust/ja4/src/tls.rs:204` reads it
  through `first`. R18 and R19 above record the results, and this reading records why they
  differ.

  - **FoxIO Python reads `U+FFFD`.** tshark writes the Unicode replacement character for
    a byte it cannot decode. `python/ja4.py:156-157` tests each end character against 128,
    so the replacement character writes `9` at either end. At `27f0cbf9` FoxIO Python
    tested the first character alone, so the replacement character reached the fingerprint
    from the last position.
  - **FoxIO Rust writes the `tshark` escape text.** `rust/ja4/src/tls.rs:635` reads the
    field as a character sequence, so it reads a control byte as the escape text tshark
    writes. It reads the two-byte value `h\x1f` as the five characters `h`, `\`, `x`, `1`
    and `f`. `rust/ja4/src/tls.rs:644-645` then writes the first character and the last
    character of those five, which is `hf`. `rust/ja4/src/tls.rs:658-665` holds the FoxIO
    test that asserts the replacement character maps to `9`.
  - **The measurement.** The port measured both implementations at the pinned commit
    `27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8`, against a capture it built for the purpose.
    `Crank-Git/ja4plus#141` records the commands and the table, and
    `Crank-Git/ja4plus#162` records the maintainer ruling of 2026-08-07.
    **`U+FFFD` is no byte of the packet, and `\`, `x`, `1` and `f` are no bytes of the
    packet.** So a byte outside `0x20-0x7E` in a position other than the first reached no
    reference value that reads the wire, and `.claude/rules/parity.md`
    `## Where a difference comes from` names that shape a proven reference defect.
  - **The ruling of 2026-10-01 UTC.** At `16b96d95` FoxIO Python and Rust each write `9`
    for a non-ASCII end, and each one reaches that value from the replacement character
    and from a decoded multi-byte character alike. So a byte of `0x80` or higher at either
    end maps to `9` in both, whatever tshark writes for it. The maintainer adopted that
    rule in issue #801, and `Crank-Git/ja4plus#789` holds the port half. **A control byte
    still reaches the escape text, and the maintainer confirmed on 2026-10-01 UTC that it
    writes `99`.**
