---
paths:
  - "**/*.go"
  - ".github/workflows/*.yml"
  - "scripts/**"
  - "docs/specs/**/*.md"
---

# External interfaces — read the documentation, never assume

Before you write code against any interface below, confirm the operation name, the
required parameters, the response shape and the error cases from its documentation. Cite
the URL and the version in the pull-request body.

Never describe an external interface from memory. A capability you cannot confirm goes to
`Risks & open questions` in the spec, not into a requirement.

| Interface | Version pinned | Documentation |
|---|---|---|
| FoxIO JA4+ reference | The commit in `testdata/foxio.pin` | <https://github.com/FoxIO-LLC/ja4> |
| FoxIO per-stream vectors | The frozen record, the commit in `testdata/foxio-record.pin` | <https://github.com/FoxIO-LLC/ja4/tree/16b96d95c220762cf658f67d678cda2aac95c81e/python/test/testdata> |
| FoxIO per-packet vectors | The commit in `testdata/foxio.pin` | <https://github.com/FoxIO-LLC/ja4/tree/main/wireshark/test/testdata> |
| FoxIO License 1.1 | Read 2026-08-06 at `27f0cbf` | <https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE> |
| Wireshark core dissectors | `v4.6.0`, which the pin records | <https://gitlab.com/wireshark/wireshark/-/tree/v4.6.0/epan/dissectors> |
| Zeek analyzer | `8.0.0`, which the pin records | <https://github.com/zeek/zeek/tree/v8.0.0/src/analyzer/protocol> |
| `github.com/gopacket/gopacket` | v1.8.0, read 2026-11-30 | <https://pkg.go.dev/github.com/gopacket/gopacket> |
| `golang.org/x/crypto` | v0.59.0, read 2026-11-19 | <https://pkg.go.dev/golang.org/x/crypto> |
| `golang.org/x/net` | v0.63.0, read 2026-11-30 | <https://pkg.go.dev/golang.org/x/net> |
| RFC 8879 certificate compression | RFC 8879, read 2026-12-01 | <https://www.rfc-editor.org/rfc/rfc8879> |
| `github.com/dsnet/compress` | `v0.0.2-0.20230904184137-39efe44ab707`, read 2026-12-01; only its `brotli` package. The maintained `github.com/andybalholm/brotli` imports `net/http`, which FR-lookup-4 bars from the core graph | <https://pkg.go.dev/github.com/dsnet/compress/brotli> |
| `github.com/klauspost/compress` | v1.20.5, read 2026-12-01; only its `zstd` package | <https://pkg.go.dev/github.com/klauspost/compress/zstd> |
| `ja4db.com` read API | Unversioned | <https://ja4db.com> |
| `govulncheck` | Pinned in the workflow | <https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck> |
| `golangci-lint` | Pinned in `.golangci.yml` | <https://golangci-lint.run/usage/configuration/> |
| GitHub Actions workflow syntax | Current | <https://docs.github.com/en/actions/reference/workflow-syntax-for-github-actions> |
| Dependabot configuration | Version 2 | <https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference> |

## Protocol specifications

The fingerprint definitions come from FoxIO. The wire formats come from these.

| Protocol | Specification | URL |
|---|---|---|
| GREASE | RFC 8701 | <https://www.rfc-editor.org/rfc/rfc8701> |
| QUIC transport | RFC 9000 | <https://www.rfc-editor.org/rfc/rfc9000> |
| QUIC TLS | RFC 9001 | <https://www.rfc-editor.org/rfc/rfc9001> |
| QUIC version negotiation | RFC 9369 | <https://www.rfc-editor.org/rfc/rfc9369> |
| GRE | RFC 2784 | <https://www.rfc-editor.org/rfc/rfc2784> |
| VXLAN | RFC 7348 | <https://www.rfc-editor.org/rfc/rfc7348> |
| Geneve | RFC 8926 | <https://www.rfc-editor.org/rfc/rfc8926> |
| pcapng | IETF draft | <https://ietf-opsawg-wg.github.io/draft-ietf-opsawg-pcap/draft-ietf-opsawg-pcapng.html> |
| HTTP/2 | RFC 9113 | <https://www.rfc-editor.org/rfc/rfc9113> |
| HPACK | RFC 7541 | <https://www.rfc-editor.org/rfc/rfc7541> |

## Rules for this project

- **The FoxIO reference decides every disputed fingerprint.** When a library test and a
  FoxIO vector disagree, the test is wrong. Never change a vector.
- **The corpus is fetched, never committed.** It is FoxIO-licensed material. The pin in
  `testdata/foxio.pin` keeps the fetch reproducible, and it names the commit of the
  captures, the vectors and the reference tree that every reading cites. #801 removed the
  second pin that #797 added. **#875 added a second pin on 2026-11-30 UTC** for the files of
  FoxIO commit `aaf21130`, and #874 removed it when it moved the main pin on 2026-12-01 UTC.
  **`testdata/foxio-record.pin` names `16b96d95`**, the frozen record of the deleted
  per-stream vectors, `python/` and `rust/`.
  Move the pin in a commit that does nothing else.
- **The Wireshark core and the Zeek core each carry the version that the FoxIO pin
  records, and this project picks neither one.** A JA4 reference implementation reads a
  field that its host produces, so a reading of the implementation often has to read the
  host. `.github/workflows/wireshark-release.yml:15` builds the FoxIO plugin at `v4.6.0`,
  and `.github/workflows/zeek-test.yml:30` runs the FoxIO Zeek tests at
  `image: zeek/zeek:8.0.0`. Each path reads at base 1 of
  `docs/specs/foxio/README.md` `## How to read a citation`.
  **`docs/audit/upstream-versions.md` holds the measurement**, and
  `internal/repocheck/upstream_versions_test.go` fails when a moved pin leaves either row behind.
- **`ja4db.com` publishes no versioned API documentation.** Confirm the response shape
  against a live call before you change the response parser, and record the observed shape
  in the issue. Until then, leave the current parser unchanged.
- **Any network call carries a timeout, verifies the server certificate, and bounds the
  response body.** Never use `http.DefaultClient`; it has no timeout.
- **The library reaches the network only from a function whose name says it does.** A
  fingerprint lookup never performs network input or output as a side effect.
- Read-only calls are the safe way to learn the shape of a real response. Confirm anything
  that writes with the user first.
