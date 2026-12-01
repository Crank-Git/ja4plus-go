//go:build conformance

package ja4plus

import (
	"path/filepath"
	"testing"
)

// TestTheJA4HLanguageCodeMatchesTheFoxIOLanguageVector reads the eight requests of
// `pcap/http-accept-language.pcap` at FoxIO aaf2113 and compares the base JA4H value of
// each one with `wireshark/http-accept-language.pcap.json`.
//
// The maintainer ruled on 2026-11-30 UTC, in #872, that the dissector decides the language
// code, and Crank-Git/ja4plus#812 holds the port half of the ruling. The test compares the
// base value alone. The raw forms end in `__` at that commit, and #874 owns that ending.
func TestTheJA4HLanguageCodeMatchesTheFoxIOLanguageVector(t *testing.T) {
	conformanceSkipWithoutNextCorpus(t)

	const capture = "http-accept-language.pcap"

	packets := loadPCAP(t, filepath.Join(foxioNextCorpusDir, "pcap", capture))
	records := conformanceReadPacketVector(t, filepath.Join(foxioNextCorpusDir, "wireshark", capture+".json"))
	expected := conformanceExpectedFromPacketVector(t, capture, records)
	produced := conformanceProducedByFrame(t, capture, packets)

	compared := 0

	for key, want := range expected {
		if key.Method != "JA4H.1" {
			continue
		}

		compared++

		if got := produced[key]; got != want {
			t.Errorf("frame %s: got %q, want %q", key.Stream, got, want)
		}
	}

	if compared != 8 {
		t.Errorf("the vector holds %d JA4H values, and the capture holds 8 requests", compared)
	}
}
