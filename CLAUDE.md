# ja4plus-go

A Go library and command-line program for JA4+ network fingerprinting. It reads packets
through `gopacket`. JA4+ is a set of standards that FoxIO publishes. This library is an
independent Go implementation.

**FoxIO names twelve methods, and this project implements twelve methods. The two lists
differ.** `License FAQ.md:5` of FoxIO, at the commit that `testdata/foxio.pin`
names, lists JA4Scan and omits JA4. This project implements JA4, and it implements no
JA4Scan. **`JA4LFingerprinter` writes both JA4L and JA4LS, so ten fingerprinters carry eleven
methods.** The opt-in package `scan` carries the twelfth, JA4TScan, and no fingerprinter
carries it. Read the ten as a count of fingerprinters, and never as a count of methods. A
document that states "ten methods" is wrong, and a test holds that count. #796 moved the
method count from eleven to twelve on 2026-10-01 UTC.

**The library is at `v1.0.0`, and that tag froze the exported API.** `git ls-remote --tags
origin` names the tag at `248f3e7`, and `gh release list` names the `v1.0.0` release of
2026-08-15 UTC. Both were measured on 2026-08-16 UTC. FR-release-40 of
`docs/specs/features/10-release.md` puts the tag on `master`, and `master` carries it. So
the exported names and signatures stay stable for the whole `v1` series.

**The freeze needed four things, the maintainer cut the tag, and each one is now
history.** No current work waits on one of them.

1. The output matches the FoxIO reference, and `testdata/deviations.json` records each
   accepted difference.
2. The concurrency contract is explicit and correct.
3. The license states the FoxIO terms.
4. This library and the Python port produce the same fingerprint.

**The `v1.5.0` release is a minor version, and it changes no exported name.** It is
prepared on 2026-12-01 UTC. It moves fingerprint values on the same input. JA4H writes the
raw form with `__` for an empty cookie part (#887), reads an HTTP request over UDP port 1900
(#895), and writes the method code of the dissector method table (#906). JA4X decodes an
RFC 8879 compressed certificate (#889), and JA4 and JA4S read a DTLS handshake and write `d`
(#897, #903). JA4L-C writes the bare ACK value alone (#896), JA4L and JA4LS write the third
field of the dissector (#888), and JA4L reads every QUIC packet of a datagram (#927). JA4T reads
the opening SYN alone (#890), and `Processor.GetShardKey` keys an ICMP packet that quotes a
TCP header by its connection, with no change of signature. The release adds two modules,
`github.com/dsnet/compress` and `github.com/klauspost/compress`, for #889. The `v1.4.0` tag
exists, and that release moves three fingerprint values on the same input: the ALPN end bytes
of JA4 and JA4S (#871), the JA4H language code (#872), and the inner tunnel time-to-live of
JA4L and JA4LS (#873). It moves the FoxIO pin to `aaf21130` and adopts a new order of
authority under #874, and it takes gopacket v1.8.0 and `golang.org/x/net` v0.63.0 under #870.
The `v1.3.4` tag exists, and that release moves the build toolchain to go1.26.11
under #856. The `v1.3.3` tag exists, and that release moves the build toolchain to go1.26.10 under
#849. The `v1.3.2` tag exists, and that release moves the build toolchain to go1.26.9 under
#844. The `v1.3.1` tag exists, and that release holds the JA4T option length rule of #814.
The `v1.3.0` tag exists,
and that release adds the package `scan` and changes no frozen name of `v1`. The `v1.2.0`
tag exists. That release raises the minimum
language version to Go 1.26, and #791 holds the ruling. The `v1.1.1` tag exists, and it
carries the recovery of `v1.1.0`. The `v1.1.0` release raises the minimum language version
to Go 1.25, and #725 holds the ruling. A minor version adds a name, and it breaks no frozen name. **The `v1.1.0` release job failed
at its release notes step**, so that version reaches the module proxy and no GitHub release.
#779 holds the recovery, and the `## [v1.1.1]` section of `CHANGELOG.md` holds the record.

**`git describe` on a work branch still reads `v0.3.0`, and that is not a stale
statement.** The `v1.0.0` tag sits on `master`, and no head of `dev` descends from it, so
`git describe --tags --abbrev=0` names `v0.3.0` as the nearest reachable tag of a work
branch, measured on 2026-08-16 UTC. A document that reads a tag from a work branch reads
`v0.3.0` for that reason, and never because this project cut no tag. **Re-measure the
commit count with the command, and never read one from a document.**

## Where the design lives

Design lives in `docs/specs/`. Read `docs/specs/spec.md` and the relevant
`docs/specs/features/*.md` before you build a feature. Open `docs/specs/spec.html` in a
browser for the readable overview.

The `## Terms` table in `docs/specs/spec.md` is this project's controlled vocabulary.
Read it before you write a domain word in a document, an issue, or a code comment.

`docs/specs/foxio/` holds the evidence. It transcribes each FoxIO image as numbered rules,
recovers the seven text specifications that FoxIO deleted, and records the reading of each
reference implementation. **Read the transcription before you change a fingerprint value.**

The `## Parity with ja4plus` section of `docs/specs/spec.md` holds the divergence register.
The Python port at `Crank-Git/ja4plus` shipped first and ruled first, and about twenty rows
of that register name a change to this repository. Read
`.claude/rules/parity.md` before you touch a fingerprint value or an exported name.

## Stack

- Go 1.26 or later. **That sentence states a language version, and it states no build
  toolchain.** #438 established the reading on 2026-08-13, and `go.mod` declares
  `go 1.26.0`. **The `or later` names the toolchain that compiles the module**, and it
  names no toolchain that builds a released binary.
- **The maintainer ruled the language version on 2026-09-30 UTC, and #791 holds the ruling
  and the reversal path.** The version was 1.25 until that date. `golang.org/x/crypto`
  v0.56.0 and later, and `golang.org/x/net` v0.59.0 and later, each declare `go 1.26.0`, so
  every later bump of either module forces the move. **The ruling drops every Go 1.25
  consumer.**
- **The maintainer ruled the earlier move on 2026-08-15, and #725 holds that ruling.** The
  version was 1.24 until that date. `github.com/gopacket/gopacket`
  v1.7.1 declares `go 1.25.0` in its own `go.mod`, and Go requires the main module to
  declare a language version at or above every dependency. **v1.7.1 repairs a decoder panic
  on untrusted input, under `GHSA-6h9g-cjv3-pg2c`**, and no patch release of the 1.6 line
  carries that repair. **The ruling drops every Go 1.24 consumer**, and it lands in v1.1.0.
- **The minimum build toolchain is go1.26.11, and it answers a different question from the
  language version above.** A language version decides which consumer compiles the module.
  **A build toolchain decides which standard library a built binary links.** So a Go 1.26
  toolchain compiles this module, and a later toolchain is not a clean toolchain by itself:
  go1.26.5 links 4 called vulnerabilities and go1.26.6 links 0, measured on 2026-08-14.
  go1.26.8 links 9 and go1.26.9 links 0, measured on 2026-10-14 UTC.
  go1.26.9 links 1 and go1.26.10 links 0, measured on 2026-10-28 UTC.
  go1.26.10 links 1 and go1.26.11 links 0, measured on 2026-11-15 UTC.
- **The maintainer ruled the toolchain question on 2026-08-14**, and #472 holds the ruling
  and the reversal path. `docs/implementation-notes.md` and `doc.go` state the
  measurement. **Every CI job
  builds on the range `~1.26.11`**, and `goToolchainRange` in `internal/repocheck/foundation_test.go` states
  that range once for both workflows.
- `github.com/gopacket/gopacket` for packet decoding. The maintainer decided the move from
  `github.com/google/gopacket` on 2026-08-13, and #438 carried it.
- **`golang.org/x/crypto` for one package, and that package is `hkdf`.**
  `internal/parser/quic.go` imports `golang.org/x/crypto/hkdf` for QUIC key derivation, and
  no other file of the tree imports the module, measured on 2026-08-15 UTC. **This library
  decodes SSH in `internal/parser/`, and it imports `golang.org/x/crypto/ssh` nowhere.** So
  an `x/crypto` bump reaches no JA4SSH value and no JA4 value. **The bullet read
  `golang.org/x/crypto` for SSH and hashing until batch #725**, and that sentence made every
  `x/crypto` bump read as a JA4SSH risk.
- **The default build holds no cgo, and it cross-compiles to five platforms.** Every
  released binary is built with `CGO_ENABLED=0`.
- **One build path uses cgo, and the `libpcap` build tag selects it.** It exists so that
  `ja4plus watch` reaches macOS, because `pcapgo`'s pure-Go capture handle is Linux-only.
  Never add a cgo dependency outside that tag, and never build a release artifact with it.
- MkDocs with the Material theme for the documentation site. It runs in one CI job and no
  Go code depends on it.

## Layout

| Path | Holds |
|---|---|
| `*.go` at the root | Package `ja4plus`: one fingerprinter per method, `Processor`, the local database lookup. |
| `ja4db/` | Package `ja4db`: the remote lookup at `ja4db.com`. It is the one package of the library that reaches the network. |
| `internal/parser/` | Protocol decoding for TLS, QUIC, HTTP, SSH, TCP streams, X.509 and GREASE. |
| `internal/dbcache/` | The validation of a downloaded database, the 16 MB bound and the atomic cache write. |
| `scan/` | Package `scan`: the JA4TScan active scanner. It is opt-in, and no passive package imports it. `internal/repocheck/scan_boundary_test.go` holds that boundary. |
| `cmd/ja4plus/` | The command-line program. |
| `data/` | The embedded FoxIO fingerprint mapping. |
| `internal/capture/` | Opening a live interface. Holds the pure-Go backend, the libpcap backend, the unsupported-platform fallback, and one permission probe for each of Linux, macOS and every other platform. Holds the link that sends the JA4TScan SYN, and the read of the routing table and the neighbor table. |
| `internal/keylog/` | Reading a pcapng Decryption Secrets Block and a key log in the NSS key log format. |
| `internal/repocheck/` | Package `repocheck`: the tests that read this repository rather than this library. It holds no production Go file, so it contributes no statement to the coverage total. |
| `internal/deviations/` | The schema and the reader of `testdata/deviations.json`. Package `ja4plus` and package `repocheck` both read the register, and neither one imports the other's test files. |
| `internal/repofile/` | The tracked paths of this repository and the reader for them: the documentation-site layout, the two publish workflows, and the production Go files of one directory. |
| `testdata/foxio/` | The fetched FoxIO corpus. Not tracked in git. |
| `testdata/deviations.json` | The register: one entry per accepted difference from a FoxIO value. Tracked. |
| `docs/specs/` | The spec package. Tracked. Not published to the site. |
| `docs/specs/foxio/` | The FoxIO transcriptions and readings that every ruling cites. |
| `docs/audit/` | Audit findings, the conformance report and the recorded decisions. |
| `docs/` (the rest) | The pages the documentation site publishes. |

A new fingerprinter file goes at the root. New protocol decoding goes in
`internal/parser/`. Interface capture goes in `internal/capture/`. Nothing that reads a
packet belongs in `cmd/`.

**Every remote lookup of the library goes in `ja4db/`.** The maintainer ruled that boundary
on 2026-08-14, and `docs/audit/network-boundary.md` holds the record. The core package
imports no HTTP client, and `internal/repocheck/network_boundary_test.go` fails on an import that breaks the
rule.

**The boundary names an HTTP call and a remote lookup, and it names no raw socket.** The
maintainer narrowed it on 2026-08-15, and `docs/audit/network-boundary.md` holds that
amendment. A remote lookup reaches `ja4db.com`. A raw socket of `internal/capture/` reads a
local interface for `ja4plus watch`, and it sends a SYN to a remote host for `ja4plus scan`.
Neither one is a remote lookup, so `internal/capture/` stays in the layout table above.
`internal/repocheck/network_boundary_test.go` permits a socket open in that directory alone, and it
fails on a second package that opens one. **Issue #613 is the reversal path.**

**The maintainer ruled on 2026-10-01 UTC, in #796, that the scanner changes no part of that
rule.** Every socket open stays in `internal/capture/`, and package `scan` reaches a socket
only through `capture.OpenLink`. `TestOnlyTheScanPackageCallsOpenLink` fails on a second
caller, and the `## The amendment of 2026-10-01` section of
`docs/audit/network-boundary.md` holds the record. **Issue #796 is the reversal path.**

## Commands

| Command | What it does |
|---|---|
| `make build` | Build the command-line program into `bin/`. |
| `make test` | Run the unit tests under the race detector. |
| `make lint` | Run `golangci-lint` at the pinned version, with one cache for this checkout. |
| `make lint-cache-check` | Prove the stale linter cache defect of #257, and prove the repair. |
| `make corpus` | Fetch the FoxIO corpus at the pinned commit. |
| `make conformance` | Run the conformance suite against the corpus. |
| `make fuzz` | Run each fuzz target for 30 seconds. The recipe reads the target list from the tree, and no document states the count. |
| `make bench` | Run the benchmarks with allocation counts. |
| `make cover` | Report total statement coverage. |
| `make vuln` | Scan for a known vulnerability with `govulncheck`. Install the version that `.github/workflows/ci.yml` pins. |
| `make mutate` | Run the mutation sweep with `gremlins` over the named package set. #90 added the target on 2026-08-14, under Epic #89. It installs the pinned tool first. Slow. Gates nothing. |
| `make prerelease` | Run the pre-release cases behind the `prerelease` build tag. Epic #94 built the target and the cases on 2026-08-14. It prints one summary line for each case, and `prereleaseCases` in `internal/repocheck/prerelease_registry_test.go` states which case proves its requirement today. |
| `make docs` | Build the documentation site with `mkdocs build --strict`. #84 added the target on 2026-08-14. Install the pins of `docs/requirements.txt` first, or override the generator: `make docs MKDOCS=.venv/bin/mkdocs`. |

Run `make corpus` once before `make conformance`. The conformance suite skips without it.

**`make fuzz` reads the target list from the tree**, with `go test -list '^Fuzz'` over
`go list ./...`. So a new target joins the run without an edit to the `Makefile`. Epic 6
added its targets on 2026-08-14, and the recipe found every one of them. **The two targets
that the tree already held are `FuzzNoExportedFunctionPanicsOnAnyFrame` and
`FuzzTCPOptionEntriesReadsAnyOptionRegion`.** Re-measure the count with
`grep -rn --include='*_test.go' '^func Fuzz' .` rather than reading it from a document.
**The command owns that count, and no document states it.**
`.claude/rules/ste.md` `## One document owns each measured count` states the rule, and
`internal/repocheck/measured_count_ownership_test.go` fails when a document states the value.

**One run of `make fuzz` costs 30 seconds for each target of the tree**, because it fuzzes
them in turn. Multiply the count that the command above reports by 30 seconds.

**`make mutate` sweeps every package of the module except `cmd/ja4plus` and `examples/`.**
That set is the named set of FR-mutation-4, and #90 concluded it from a measurement rather
than from an assumption. `PKG` in the `Makefile` holds the set, and the `exclude-files` list
of `.gremlins.yaml` holds the two exclusions.
`docs/specs/features/15-mutation-sweep.md` `## Out of scope` declines `cmd/ja4plus`, and no
test reaches `examples/`.

**The set holds 1675 mutations**, measured on 2026-08-14 with `gremlins` v0.6.0: 1473
runnable and 202 not covered. **One run of the whole set takes about 20 minutes on a 10-core
machine, and that figure adds the four rows below.** It is an extrapolation, and never a
measurement. Sweep one package instead with `make mutate PKG=./internal/parser`.

| Path | Mutations | Wall clock | Killed | Lived | Not covered | Timed out |
|---|---|---|---|---|---|---|
| `./internal/dbcache` | 16 | 3s | 15 | 1 | 0 | 0 |
| `./ja4db` | 31 | 16s | 26 | 1 | 4 | 0 |
| `./internal/parser` | 882 | 2m47s | 493 | 223 | 162 | 4 |
| The root package | 663 | 15m24s | 484 | 162 | 16 | 1 |

**Each `Wall clock` cell names one run, and it names no property of the swept path.** A
second sweep of `./internal/parser` ran on 2026-08-14, and it reports 289 s.
`docs/mutation_reports/2026-08-14-internal-parser.md` holds that figure, and the row above
holds 2m47s. **Both figures are wall clock, and neither one is a transcription defect.** One
run of `gremlins` v0.6.0 reports one elapsed value to the console and to the JSON, so two
values name two runs. The four verdict counts agree, because the mutation set and its
verdicts are deterministic. Wall clock is not deterministic, because the machine load moves
it. The `mutate` comment of the `Makefile` holds the reading, and round 59 of the
`## Changelog` of `docs/specs/spec.md` records it.

**The four rows hold 1592 mutations, and the set holds 1675.** The difference of 83 is
`internal/capture` at 29, `internal/keylog` at 45 and `internal/fuzzprop` at 9, each
measured with `gremlins unleash --dry-run` on 2026-08-14. **No sweep of those three has
run**, so no row above names one.

**The root package costs 1.39 seconds for each mutation, and `internal/parser` costs between
0.19 and 0.33 seconds.** That is a ratio of between about four and about seven, and the suite
is the reason rather than the file count. The two `internal/parser` figures divide the two
measured runs above by 882. **The conformance suite does not reach the sweep**, because it
sits behind the `conformance` build tag and `.gremlins.yaml` sets no `tags` key.

**`gremlins` reports a false `TIMED OUT` at its default timeout coefficient of 3.** It
estimates the timeout of one mutation from a `go test` run. The Go build cache serves that
run, so the estimate collapses to the cache-hit time. All 16 mutations of `internal/dbcache`
reported `TIMED OUT`, measured on 2026-08-14. `.gremlins.yaml` sets the coefficient to 120,
which is the lowest value that settles every measured package.

**A `gremlins` binary reports no version of its own.** `go install` writes no version stamp,
so the installed v0.6.0 binary prints `gremlins version dev darwin/arm64`, measured on
2026-08-14. So `make mutate` installs the pin instead of checking the PATH, and it differs
from `make vuln` for that reason.

**The `Makefile` now defines every row of this table.** Epic #89 built `mutate` and Epic #94
built `prerelease`, both on 2026-08-14, and this table names no absent target today. **The two
epics ran at the same time**, so each branch held one target and read the other as absent. The
merge of `dev` into `epic/94-prerelease-validation` is where the two readings met.

- **`make prerelease` needs the `prerelease` entry of the `.PHONY` line.** #95 added the
  target on 2026-08-14, and no directory of that name exists today. A later commit that
  adds one would stop the target, and the entry holds the recipe against that.
  `TestTheMakefileRunsThePrereleaseCases` in `internal/repocheck/prerelease_registry_test.go` holds the entry.
- **`make mutate` needs the `mutate` entry of the `.PHONY` line, and the reason differs
  from the `docs` reason below.** The repository root holds no path named `mutate`, so the
  trap that `docs/` produces does not apply today. The entry guards a later change that
  adds such a path. `TestTheMutateTargetIsPhony` in `internal/repocheck/mutation_sweep_test.go` holds the
  entry, and it also holds the reading: it fails when a path named `mutate` appears.
- **`make docs` needs the `docs` entry of the `.PHONY` line, and that entry is not
  decoration.** `docs/` is a directory of this repository, so make reads the bare target
  name as that directory and finds it already up to date. Without the `.PHONY` entry it
  prints ``make: Nothing to be done for `docs'.`` and it exits 0 without a site build.
  `TestTheMakefileBuildsTheSite` in `internal/repocheck/mkdocs_config_test.go` holds the entry.
- `make vuln` exits 3 when the library calls a vulnerable function. It exits 0 when a
  vulnerable module reaches the build and no call reaches it, and it prints a count of
  that second kind. **The scanner reads the Go version of the `go` command on the PATH**,
  so a second toolchain reports a second result.

## A change is done when

1. `go build ./...` succeeds.
2. `go test -race ./...` passes.
3. `make lint` reports nothing. **Run the linter through `make lint`, and never as a bare
   `golangci-lint run`.** A bare run reads the linter cache of the whole user account. That
   cache holds an absolute path from another checkout, and #257 records the false failure
   it produces.
4. `make conformance` reports no deviation that `testdata/deviations.json` does not hold,
   and the register holds no entry whose comparison now matches.
5. Coverage does not fall below the value in `.coverage-floor`. **#68 created that file on
   2026-08-13, and this step is runnable today.** Run `make cover`, and read the total
   against the value in the file. The CI coverage job fails on a total below it.
6. `make docs` succeeds, when the change touches a page. **#84 made this step runnable on
   2026-08-14.** Install the pins of `docs/requirements.txt` into a virtual environment
   first. The site publishes `docs/` and it excludes `docs/specs/` and `docs/audit/`, so a
   change to the spec package alone leaves this step untouched.

## Conventions

- **No agent runs `git stash` in a worktree of this repository.** Every worktree shares one
  stash ref, so a stash here destroys the work of another worktree. Copy the file with `cp`
  before you change it. Restore a committed file with `git checkout -- <file>`.
  `.claude/rules/worktrees.md` holds the reason, the third alternative and the git hook.
- **The project manager runs one cross-member review at every batch gate.** Spawn it with
  no `name`. Read the spawn response. A response that names a mailbox reached the
  cross-session path, and that path can return an idle signal and no text. A cross-member
  review that returns no text checked nothing. The project manager then runs the six
  categories by hand, and it says so in the gate comment.
  `.claude/rules/cross-member-review.md` holds the measurement, the return contract and
  the procedure.
- **A finding earns a tracker issue in five cases, and never otherwise.** The maintainer
  adopted this policy on 2026-08-13. A finding earns an issue when it touches one of these.
  - Behavior.
  - A fingerprint value.
  - A guard that guards nothing.
  - A blocked epic.
  - A question the maintainer must rule.

  **The batch documentation round repairs every other finding, in the batch that found it,
  and it files no issue.** A falsified sentence, a moved citation, a missing term and a
  stale count each reach the round. **The round reports a finding that turns out to touch
  behavior**, and that finding then becomes an issue under the five cases above.

  The measurement that earned the policy: of 42 loose open issues, about twenty repaired a
  sentence, a citation, a term or a stale count. **Each repair produced more issues.** #410
  exists because #398 edited a file. #419 exists because #355 edited a file. #436 exists
  because #70 measured something. **The backlog regenerated at about the rate it closed.**
- **One document owns each measured count, and every other document cites that owner.**
  `.claude/rules/ste.md` `## One document owns each measured count` states the rule, the
  owner of each class and the two permitted restatements. **This file owns no measured
  count**, and it cites each owner. **A schema count is not a measured count**, so the
  method counts and the ten fingerprinters above stay here. #757 earned the rule from a
  measurement of the closed backlog on 2026-08-16 UTC.
- **The FoxIO reference decides every disputed fingerprint.** A test that disagrees with
  the reference is wrong. Never change a FoxIO vector to make a test pass.
- **Where the FoxIO implementations disagree, a person decides.** That is a ruling, not a
  reading, and it is the maintainer's to make. Stop and ask. A ruling lands in this
  repository and in the Python port together, or in neither.
- **A ruling carries a register entry or a test.** A ruling that records neither is a
  ruling the next reader cannot find.
- **A ruling record quotes no live measurement without its date.** A live measurement reads
  a source that moves without a change to this repository. The `govulncheck` count is one
  such measurement. On `go1.24.13` it reported 9 vulnerabilities of the standard library
  that this library calls on 2026-08-13, and 13 on 2026-08-14. **No line of this repository
  changed between the two runs.** So write the date beside every live figure. Four places
  carry one.
  - A ruling comment.
  - A pull-request body.
  - A document.
  - A code comment.

  `TestTheToolchainPagesDateTheVulnerabilityMeasurement` in `internal/repocheck/go_toolchain_statement_test.go`
  holds the rule for `docs/implementation-notes.md` and for `doc.go`. Batch #493 earned
  this rule.
- **Every date of this repository states the UTC calendar day.** Batch #493 recorded the
  ambiguity. The environment reported 2026-08-13 local and 2026-08-14 UTC on one day, and
  each tracker timestamp reads UTC. A ruling record names a reversal path, so two clocks
  give one ruling two dates. **Write the UTC day, and never the local day.**
- **Never run the Python port from a test.** The shared FoxIO vector set is the parity
  gate. See `.claude/rules/parity.md`.
- **One `Processor` serves one goroutine.** The core is lock-free by design. Route packets
  with `GetShardKey`, or share one `SyncProcessor`. Read `.claude/rules/concurrency.md`
  before you touch fingerprinter state.
- **Every packet is untrusted input.** Bounds-check every length field before you slice.
- **The library writes nothing to standard output or standard error.** All output belongs
  to `cmd/ja4plus`.
- **A fingerprinter returns a non-fatal error, never a panic.**
- **Match the surrounding style.** Do not reformat or refactor code the change does not
  need.
- Commit messages use the form `type(scope): summary`, as the existing history does.
- **`README.md` is exempt from Simplified Technical English**, and it uses the voice of the
  maintainer. `.claude/rules/ste.md` states the exception and the two rules that still bind
  the README: US English, and one owner for each measured count.

## License

The original Go code is BSD 3-Clause. FoxIO licenses every method except JA4 under FoxIO
License 1.1, which permits non-commercial use only. `NOTICE` holds the FoxIO terms. Do
not write that this library is BSD 3-Clause without that qualification. See
`docs/specs/features/01-licensing.md`.

**Never state that this project's method list equals FoxIO's.** Three FoxIO records at the
pinned commit name three different sets: `License FAQ.md:5` names twelve methods, the
FoxIO `README.md:252` names fifteen, and `LICENSE:3` names thirteen and spells the scanner
`JA4SScan`. Name the methods this project implements, and cite the pinned commit.
