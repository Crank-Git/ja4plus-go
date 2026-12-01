package repocheck

import (
	"strings"
	"testing"
)

// The maintainer ruled issue #543 on 2026-08-14. The SYN bit test of ruling #126 reaches
// JA4L, and it reaches JA4T as well. `wireshark/source/packet-ja4.c:1266` is one line, and
// both methods read it. Every line of this file reads FoxIO `16b96d95`, which the audit page
// cites, and a reader finds each file below `testdata/foxio-record/reference/`. The main pin
// `aaf21130` moved the dissector lines.
//
// **The maintainer ruled on 2026-12-01 UTC, under #890, that ruling #543 stands.** The
// dissector at `aaf2113` drops the congestion bits at `wireshark/source/packet-ja4.c:1284`,
// and it tests `(tcp_flags & 0x012) == 0x002` at `wireshark/source/packet-ja4.c:1287` and
// `(tcp_flags & 0x012) == 0x012` at `wireshark/source/packet-ja4.c:1300`. No value moves,
// and #890 is the reversal path.
//
// The dissector tests the whole flag byte for equality, so a SYN that carries one more flag
// bit reaches no branch. The connection record never fills, and the per-packet vector file
// names no JA4L key for it. The library reads the SYN bit alone, so it publishes a value
// that the vector file does not hold.
//
// These tests hold the ruling, because the vector set names no key that a comparison could
// separate. `.claude/rules/rulings.md` `## Where a ruling is recorded` requires a register
// entry or a test. The register holds no entry under #543, because ruling #888 closed the
// four entries, so this ruling carries the test alone. Issue #543 is the reversal path.

// ja4lSYNBitRulingIssue names the issue that holds the ruling of 2026-08-14.
const ja4lSYNBitRulingIssue = "#543"

// ja4lSYNBitRulingCitations names each reference location that states the SYN bit test.
var ja4lSYNBitRulingCitations = []string{
	"wireshark/source/packet-ja4.c:1266",
	"wireshark/source/packet-ja4.c:1279",
	"python/ja4.py:554",
	"zeek/scripts/fingerprints/ja4l/main.zeek:85",
	"rust/ja4/src/time/tcp.rs:213",
	"rust/ja4/src/time/tcp.rs:214",
}

// ja4lSYNBitDeclines names each per-packet value that declined under the ruling, with the
// value the library produced before #888 moved every value to a payload frame. The two captures are the only two of the corpus that open a
// connection with a SYN that carries one more flag bit.
var ja4lSYNBitDeclines = map[string]string{
	"gre-sample.pcap/12/JA4LS.1":     "22952_63",
	"gre-sample.pcap/13/JA4L.1":      "36_64",
	"macos_tcp_flags.pcap/2/JA4LS.1": "17255_63",
	"macos_tcp_flags.pcap/3/JA4L.1":  "62_64",
}

// The four values below left the register on 2026-12-01 UTC. The library produced each one on
// the SYN-ACK frame, and the dissector produced none. The maintainer ruled in #888 that the
// library writes each value on the frame that the dissector writes, so the library now writes
// no value on those four frames, and each comparison matches. A register entry for one of
// them is a closed deviation, and the conformance suite fails on it.
func TestTheRegisterHoldsNoDeclineForAnExtraFlagBitSYNValueSinceRuling888(t *testing.T) {
	for _, entry := range readDeviationRegister(t) {
		if _, declined := ja4lSYNBitDeclines[entry.Key]; declined {
			t.Errorf("the register holds the entry %q under %s, and ruling #888 closed that deviation",
				entry.Key, entry.Ruling)
		}
	}
}

func TestTheJA4LTranscriptionStatesThatTheSYNBitTestReachesJA4L(t *testing.T) {
	page := readRepoFile(t, "docs/specs/foxio/JA4L.md")

	for _, citation := range ja4lSYNBitRulingCitations {
		if !strings.Contains(page, citation) {
			t.Errorf("docs/specs/foxio/JA4L.md cites %q nowhere, and the ruling of %s reads that line",
				citation, ja4lSYNBitRulingIssue)
		}
	}

	if !strings.Contains(page, ja4lSYNBitRulingIssue) {
		t.Errorf("docs/specs/foxio/JA4L.md names %s nowhere, and that issue holds the ruling",
			ja4lSYNBitRulingIssue)
	}
}
