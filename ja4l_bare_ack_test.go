package ja4plus

import (
	"testing"
	"time"
)

// TestJA4LWritesOneClientValueOnFrameFThatMeasuresTheBareACK holds the ruling of #896 and the frame of #888.
//
// A TCP handshake followed by client data writes one JA4L-C value, and the value measures
// the bare ACK. The dissector writes that one value alone. The second value of ruling #196
// rested on the deleted `python/ja4.py:561` and `python/common.py:101`. The maintainer
// reversed ruling #196 on 2026-12-01 UTC in #896, and Crank-Git/ja4plus#826 holds the other
// half. The bare ACK itself writes no value, because the maintainer ruled on 2026-12-01 UTC
// in #888 that the value lands on frame F.
func TestJA4LWritesOneClientValueOnFrameFThatMeasuresTheBareACK(t *testing.T) {
	// The Client Hello of badcurveball.pcap follows the bare ACK by 7 microseconds. A client
	// point that moved to the Client Hello would write part a as 2181, and the bare ACK gives
	// 2177.
	plan := ja4lPlan{
		ServerTTL: 238,
		SynAck:    1563 * time.Microsecond,
		Ack:       5918 * time.Microsecond,
		D:         5925 * time.Microsecond,
		E:         6000 * time.Microsecond,
		F:         6100 * time.Microsecond,
	}

	results := playJA4L(t, NewJA4L(), plan)

	if len(results["ACK"]) != 0 {
		t.Errorf("bare ACK: expected no value, got %v", ja4lFingerprints(results["ACK"]))
	}

	if len(results["D"]) != 0 {
		t.Errorf("Client Hello: expected no second JA4L-C value, got %v", ja4lFingerprints(results["D"]))
	}

	ja4lWantValues(t, "frame F", results["F"], "JA4L-S=781_238_37", "JA4L-C=2177_64_50")
}
