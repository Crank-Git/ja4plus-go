//go:build conformance

package ja4plus

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// JA4L writes the values of the Zeek baseline `tests.ja4-conn-geneve` on `geneve.pcap`.
//
// The baseline holds `125000_60` for JA4L-S and `62500_50` for JA4L-C on every tunneled
// connection, because Zeek reads the time-to-live of the inner packet. The outer layer
// carries 200, so a library that reads it writes `125000_200`. Issue #873 holds the ruling of
// 2026-11-30 UTC, and Crank-Git/ja4plus#813 holds the other half. FoxIO `aaf21130` holds the
// capture and the baseline.
func TestJA4LWritesTheValuesOfTheZeekBaselineOnGenevePcap(t *testing.T) {
	conformanceSkipWithoutNextCorpus(t)

	baseline, err := os.ReadFile(filepath.Join(foxioNextCorpusDir,
		"reference/zeek/testing/Baseline/tests.ja4-conn-geneve/output"))
	if err != nil {
		t.Fatalf("the baseline is unreadable: %v", err)
	}

	// Column 0 holds JA4L-C, and column 1 holds JA4L-S.
	var wantClient, wantServer []string

	for _, line := range strings.Split(string(baseline), "\n") {
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		columns := strings.Split(line, "\t")
		if columns[0] != "(empty)" && !slices.Contains(wantClient, columns[0]) {
			wantClient = append(wantClient, columns[0])
		}

		if columns[1] != "(empty)" && !slices.Contains(wantServer, columns[1]) {
			wantServer = append(wantServer, columns[1])
		}
	}

	var gotClient, gotServer []string

	processor := NewProcessor()

	for _, packet := range loadPCAP(t, filepath.Join(foxioNextCorpusDir, "pcap/geneve.pcap")) {
		results, _ := processor.ProcessPacket(packet)

		for _, result := range results {
			if result.Type != "ja4l" {
				continue
			}

			label, value, _ := strings.Cut(result.Fingerprint, "=")

			switch label {
			case "JA4L-C":
				if !slices.Contains(gotClient, value) {
					gotClient = append(gotClient, value)
				}
			case "JA4L-S":
				if !slices.Contains(gotServer, value) {
					gotServer = append(gotServer, value)
				}
			}
		}
	}

	slices.Sort(wantClient)
	slices.Sort(wantServer)
	slices.Sort(gotClient)
	slices.Sort(gotServer)

	if !slices.Equal(gotClient, wantClient) {
		t.Errorf("JA4L-C values = %v, the baseline holds %v", gotClient, wantClient)
	}

	if !slices.Equal(gotServer, wantServer) {
		t.Errorf("JA4L-S values = %v, the baseline holds %v", gotServer, wantServer)
	}
}
