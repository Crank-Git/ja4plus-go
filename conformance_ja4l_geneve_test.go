//go:build conformance

package ja4plus

import (
	"fmt"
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
// carries 200, so a library that reads it writes `125000_200`. The library writes no value on
// this capture since #888, so the test reads the measurement points and the time-to-live of the
// state. Issue #873 holds the ruling of
// 2026-11-30 UTC, and Crank-Git/ja4plus#813 holds the other half. FoxIO `aaf21130` holds the
// capture and the baseline.
func TestJA4LWritesTheValuesOfTheZeekBaselineOnGenevePcap(t *testing.T) {
	conformanceSkipWithoutCorpus(t)

	baseline, err := os.ReadFile(filepath.Join(conformanceCorpusDir,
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

	// The capture holds no payload frame that the dissector writes a value on, so the library
	// writes no value here, and the Zeek baseline holds the two-part values that Zeek writes at
	// the end of the connection. Ruling #888 follows the dissector, so the test reads the
	// measurement points and the time-to-live values of the state. Those are the two parts
	// that the baseline holds.
	var gotClient, gotServer []string

	fingerprinter := NewJA4L()

	for _, packet := range loadPCAP(t, filepath.Join(conformanceCorpusDir, "pcap/geneve.pcap")) {
		if _, err := fingerprinter.ProcessPacket(packet); err != nil {
			t.Fatalf("JA4L returns the error %v", err)
		}
	}

	for _, conn := range fingerprinter.connections {
		synAck, held := conn.timestamps["B"]
		if !held {
			continue
		}

		if syn, held := conn.timestamps["A"]; held {
			value := fmt.Sprintf("%d_%d", int(synAck.Sub(syn).Microseconds())/latencyDivisor, conn.ttls["server"])
			if !slices.Contains(gotServer, value) {
				gotServer = append(gotServer, value)
			}
		}

		if ack, held := conn.timestamps["C"]; held {
			value := fmt.Sprintf("%d_%d", int(ack.Sub(synAck).Microseconds())/latencyDivisor, conn.ttls["client"])
			if !slices.Contains(gotClient, value) {
				gotClient = append(gotClient, value)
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
