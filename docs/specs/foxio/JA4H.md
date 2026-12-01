# JA4H: HTTP Client Fingerprint

This page transcribes the FoxIO image that specifies JA4H. **This page records what each
source states, and it decides no value.** `.claude/rules/rulings.md` states who rules.

`docs/specs/foxio/README.md` holds the inventory, the pinned commit and the rule that
states how to read a citation.

## The source

| Fact | Value |
|---|---|
| Image | [`technical_details/JA4H.png`](https://github.com/FoxIO-LLC/ja4/blob/aaf2113031b76e98642355b69bf83799c3e6b9af/technical_details/JA4H.png) |
| SHA-256 | `08592925d1371d64bf42eeed90506dddf30e4451ba062485ae437abe6c556b80` |
| Image title | `JA4H: HTTP Client Fingerprint` |
| License mark on the image | `Patent Pending` and `FoxIO License 1.1` |
| Text file at the pin | `technical_details/JA4H.md`, 278 bytes |

**This page reproduces no image.** Follow the link above to read it.

A citation names a path in the FoxIO repository at the pinned commit. **Join it to
`testdata/foxio/reference/`, except a `python/` or `rust/` path.** Such a citation on this page resolves under base 8 of that page, the frozen record `testdata/foxio-record/reference/` at `16b96d95`. Read `python/ja4h.py:13` as line 13 of
`testdata/foxio-record/reference/python/ja4h.py`. `docs/specs/foxio/README.md` states the rule,
and it names each path that the rule does not cover.

**`technical_details/JA4H.md` builds no fingerprint.** It holds one section, and that
section states the header count rule. R8 below cites it. Every other rule comes from the
image or from a reference implementation.

## What the image states

The image carries one example value. It is verbatim here, and this page rewords no part of
it.

```txt
JA4H=ge20cr13enus_974ebe531c03_b66fa821d02c_e97928733c74
```

The image labels the four parts `JA4H_a`, `JA4H_b`, `JA4H_c` and `JA4H_d`.

| Part | Value in the image |
|---|---|
| `JA4H_a` | `ge20cr13enus` |
| `JA4H_b` | `974ebe531c03` |
| `JA4H_c` | `b66fa821d02c` |
| `JA4H_d` | `e97928733c74` |

## The rules

- **R1** — One JA4H value holds four parts. One underscore separates each pair of parts.
  The image states this rule, and its example value shows three underscores.
  `python/ja4h.py:77` corroborates.

- **R2** — JA4H fingerprints one HTTP request. The image title states `HTTP Client
  Fingerprint`, and `technical_details/JA4H.md:5` states `JA4H fingerprints the HTTP
  client based on each HTTP request.`.

- **R3** — Part a opens with two characters that name the HTTP method. The image states
  `HTTP Method, GET = “ge”, PUT = “pu”, POST = “po”, etc`. `python/ja4h.py:10`
  corroborates, and `zeek/scripts/fingerprints/ja4h/main.zeek:112` corroborates.

- **R4** — **Reference split, and the maintainer ruled it on 2026-12-01 UTC, in #906.**
  The references derive the two method characters three ways, and the three disagree on a
  method the image does not name.
  - `python/ja4h.py:10` takes the first two characters of the method and lowers their
    case, for every method. `PROPFIND` produces `pr`.
  - `wireshark/source/packet-ja4.c:1106` holds a table of 43 methods whose codes are not
    always the first two characters. `PROPFIND` produces `pf`, and
    `wireshark/source/packet-ja4.c:1123` gives `MKCOL` the code `ml`.
  - `zeek/scripts/fingerprints/ja4h/main.zeek:111` holds a table of 9 methods.
  - An unknown method also splits them. `wireshark/source/packet-ja4.c:1157` writes `00`,
    `zeek/scripts/fingerprints/ja4h/main.zeek:130` writes nothing, and `python/ja4h.py:10` writes the first two
    characters.

  **The ruling.** The method code follows the 43-method table of the dissector at
  `wireshark/source/packet-ja4.c:1106` to `:1151`, with its rows at `:1107` to `:1149`, and a method that the table does not hold
  writes `00`. The match ignores the case of the method, as `g_ascii_strcasecmp` does at
  `wireshark/source/packet-ja4.c:1160`. The ruling holds for both repositories, and #906 is
  the reversal path. The library applies the whole table, so R4a no longer limits it to
  `M-SEARCH`.

- **R4a** — **Transport.** The dissector fingerprints each `http.request.method` field
  that its HTTP reader produces, and it names no transport. Wireshark routes a UDP datagram
  to that reader when either port is 1900:
  `dissector_add_uint_with_preference("udp.port", UDP_PORT_SSDP, ssdp_handle)`. So an SSDP
  `M-SEARCH` request over UDP produces a value, and `wireshark/source/packet-ja4.c:1127`
  gives `M-SEARCH` the code `ms`. The maintainer ruled on 2026-12-01 UTC, in #895, that the
  library follows the dissector, and ruling #441 is reversed. The library reads the one
  datagram, and it keeps no stream state. R4 applies the whole table.

- **R5** — Part a carries a 2-character HTTP version. The image states `HTTP Version, 2.0
  = “20”, 1.1 = “11”`. `python/ja4h.py:32` corroborates, and `zeek/scripts/fingerprints/ja4h/main.zeek:134`
  corroborates.

- **R6** — Part a carries one cookie character. The image states `Cookie, if there’s a
  Cookie “c”, if no Cookie “n”`. `python/ja4h.py:18` corroborates, and
  `zeek/src/ja4h.cc:19` corroborates.

- **R7** — Part a carries one referer character. The image states `Referer, if there’s a
  Referer “r” if no Referer “n”`. `python/ja4h.py:26` corroborates, and
  `zeek/src/ja4h.cc:20` corroborates.

- **R8** — Part a carries the count of HTTP headers, in 2 characters. The image states
  `Number of HTTP Headers (ignoring Cookie and Referer)`, and
  `technical_details/JA4H.md:9` states `2 digit number of headers, not counting Cookie and
  Referer. For 3 headers the value is "03".`. `python/ja4h.py:55` corroborates.

- **R9** — A header count above 99 produces `99`. **The image alone states no such rule.**
  `technical_details/JA4H.md:10` states `If there are more than 99, the output is 99.`,
  `python/ja4h.py:55` corroborates, and `zeek/src/ja4h.cc:23-24` corroborates.

- **R10** — The header count holds no Cookie header and no Referer header. The image
  states it, `python/ja4h.py:49` corroborates, and
  `wireshark/source/packet-ja4.c:1223` corroborates.

- **R11** — The header count holds no HTTP/2 pseudo-header. **The image alone states no
  such rule.** `python/ja4h.py:49` corroborates by removing a name that opens with a
  colon.

- **R12** — Part a ends with four Accept-Language characters. The image states `First 4
  characters of primary Accept-Language (0000 if no Accept-Language)`.
  `python/ja4h.py:14` corroborates.

- **R13** — The Accept-Language value is the primary value, which is the value before the
  first comma. `python/ja4h.py:13` corroborates, and `zeek/scripts/fingerprints/ja4h/main.zeek:95`
  corroborates.

- **R14** — The Accept-Language characters carry no hyphen and no upper-case character.
  **The image alone states no such rule.** `python/ja4h.py:13` corroborates, and
  `zeek/scripts/fingerprints/ja4h/main.zeek:96` corroborates.

- **R15** — An Accept-Language value shorter than four characters gains trailing `0`
  characters. **The image alone states no such rule.** `python/ja4h.py:15` corroborates,
  and `wireshark/source/packet-ja4.c:510` corroborates.

- **R16** — No Accept-Language header produces `0000`. The image states it, and
  `python/ja4h.py:75` corroborates.

- **R17** — **Reference split.** A non-alphabetic character inside the Accept-Language
  value produces two different results.
  - `wireshark/source/packet-ja4.c:500` writes the two hexadecimal characters of the byte,
    and it counts them as two of the four characters.
  - `python/ja4h.py:13` keeps the character, and it removes only a hyphen and a semicolon.
  - **The maintainer ruled this split on 2026-11-30 UTC, in #872, and the dissector
    decides.** The ruling reads `decode_http_lang` at `wireshark/source/packet-ja4.c:487-518`
    at FoxIO `aaf2113031b76e98642355b69bf83799c3e6b9af`, which is the pin of
    `testdata/foxio.pin` since #874. A reader
    finds that file at `testdata/foxio/reference/wireshark/source/packet-ja4.c`.
    Crank-Git/ja4plus#812 holds the port half, and #872 is the reversal path.
  - **The rule at `aaf2113`.** The function reads one byte at a time. It stops at the end
    of the value, at `,`, at `;`, or after four output characters (line 492). It skips
    whitespace and `-` (line 493). It writes a letter in lower case (lines 496-498). It
    writes every other byte, a digit included, as two lower-case hex digits that count as
    two characters (lines 499-506). It pads with `0` to four characters (lines 510-512) and
    truncates to four (line 513). So `  en - US` gives `enus`, `*` gives `2a00`, and `1a`
    gives `31a0`.
  - **The vector.** `testdata/foxio/pcap/http-accept-language.pcap` holds eight requests, and
    `testdata/foxio/wireshark/http-accept-language.pcap.json` holds one value for each.
    `TestTheJA4HLanguageCodeMatchesTheFoxIOLanguageVector` compares the base value of
    each one. `ja4hLanguageCode` in `ja4h.go` implements the rule.

- **R18** — Part b is a SHA-256 hash of the header names. The image states `Truncated
  SHA256 hash of Headers, in the order they appear`. `python/ja4h.py:76` corroborates.

- **R19** — The header name list keeps the order of the request, and no sort applies to
  it. The image states `in the order they appear`, and
  `wireshark/source/packet-ja4.c:1227` corroborates by appending in dissection order.

- **R20** — The header name list holds no header value. `python/ja4h.py:47` corroborates
  by keeping the text before the first colon.

- **R21** — Part c is a SHA-256 hash of the cookie field names. The image states
  `Truncated SHA256 hash of Cookie Fields, sorted`. `python/ja4h.py:72` corroborates.

- **R22** — The cookie field name list is sorted. The image states `sorted`,
  `python/ja4h.py:68` corroborates, and `zeek/src/ja4h.cc:58` corroborates.

- **R23** — Part d is a SHA-256 hash of the cookie field names and their values. The image
  states `Truncated SHA256 hash of Cookie Fields + Values, sorted`.
  `python/ja4h.py:73` corroborates.

- **R24** — Each entry of the part d list holds the field name, then `=`, then the value.
  **The image alone states no such rule.** `wireshark/source/packet-ja4.c:543`
  corroborates, and `zeek/scripts/fingerprints/ja4h/main.zeek:85` corroborates.

- **R25** — A comma separates each pair of entries in every JA4H list.
  `python/common.py:127` corroborates, and `wireshark/source/packet-ja4.c:542`
  corroborates.

- **R26** — A hash part holds the first 12 characters of the SHA-256 hash. The image
  states `Truncated`, and it states no length. `python/common.py:127` corroborates, and
  `wireshark/source/packet-ja4.c:662` corroborates with the format `%12.12s`.

- **R27** — A request that carries no cookie produces the zero sentinel `000000000000` in
  part c and in part d. **The image alone states no such rule.** `python/ja4h.py:72`
  corroborates, `python/ja4h.py:73` corroborates, and
  `wireshark/source/packet-ja4.c:660` corroborates.

- **R28** — An empty header list reaches part b as a hash, and never as the zero sentinel.
  **R18 names no sentinel, and R27 confines the sentinel to part c and to part d.** The
  hash of the empty string is `e3b0c44298fc`. **The implementations split two against
  two.** `python/ja4h.py:76` and `wireshark/source/packet-ja4.c:652-653` hash the empty
  string, and `wireshark/source/packet-ja4.c:664` writes that hash into the value.
  `rust/ja4/src/lib.rs:183` and `zeek/scripts/fingerprints/utils/common.zeek:64` return the sentinel. **The
  maintainer ruled the split on 2026-08-14**, and a rank 1 image rule outranks an
  implementation. **Issue #527 is the reversal path**, and the port half is
  `Crank-Git/ja4plus#612`.

## Readings this page records

A reading is a conclusion about a source. None of these carries a rule.

- **Reading 1** — **The Wireshark dissector carries a preference that removes the two zero
  sentinels of R27.** `wireshark/source/packet-ja4.c:76` declares
  `pref_omit_ja4h_zero_sections`, and `wireshark/source/packet-ja4.c:660` writes an empty
  string instead of `000000000000` when an operator sets it. The default is `false`, so
  the default output holds the zero sentinel and matches R27.

- **Reading 2** — **The Zeek package maps one HTTP version that the image does not name.**
  `zeek/scripts/fingerprints/ja4h/main.zeek:140` maps HTTP `3.0` to `30`. `python/ja4h.py:36` derives the same
  two characters from the version string, so the two agree without a shared table.

- **Reading 3** — **The example value of the image holds the Accept-Language value
  `enus`.** Part a is `ge20cr13enus`: `ge`, `20`, `c`, `r`, `13`, `enus`. R14 explains why
  the value holds no hyphen.

- **Reading 4** — **The dissector and the Zeek package write an empty cookie part of a raw
  value as an empty string between two underscores.** `wireshark/source/packet-ja4.c:626`
  joins four parts with `_` for `JA4H_r`, and `zeek/src/ja4h.cc:70` joins four parts with
  the delimiter. So a request with no cookie ends in `__`. The frozen record at `16b96d95`
  holds one underscore, because `python/ja4h.py:80` appends the cookie parts only when the
  request holds a cookie. The #874 ruling ranks the dissector above the record, and #887
  moved this library to the four-part shape.
