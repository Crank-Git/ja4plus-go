package parser

import (
	"bytes"
	"testing"
)

func TestSplitQUICDatagramReturnsEachCoalescedPacket(t *testing.T) {
	secret := bytes.Repeat([]byte{0x31}, 32)
	dcid := []byte{0x01, 0x02}

	first := quicTestProtect(t, secret, bytes.Repeat([]byte{0x01}, 40), false, dcid)
	second := quicTestProtect(t, secret, bytes.Repeat([]byte{0x01}, 60), false, dcid)
	short := quicTestProtect(t, secret, bytes.Repeat([]byte{0x01}, 40), true, dcid)

	datagram := append(append(append([]byte{}, first...), second...), short...)

	got := SplitQUICDatagram(datagram)
	if len(got) != 3 {
		t.Fatalf("SplitQUICDatagram returned %d packets, and the datagram holds 3", len(got))
	}

	for i, want := range [][]byte{first, second, short} {
		if !bytes.Equal(got[i], want) {
			t.Errorf("packet %d holds %d bytes, and the datagram holds %d bytes there", i, len(got[i]), len(want))
		}
	}
}

func TestSplitQUICDatagramStopsAtAPacketThatPassesTheDatagram(t *testing.T) {
	secret := bytes.Repeat([]byte{0x31}, 32)
	first := quicTestProtect(t, secret, bytes.Repeat([]byte{0x01}, 40), false, []byte{0x01})

	datagram := append(append([]byte{}, first...), first[:len(first)-5]...)

	if got := SplitQUICDatagram(datagram); len(got) != 1 {
		t.Fatalf("SplitQUICDatagram returned %d packets, and one packet is complete", len(got))
	}
}

func TestSplitQUICDatagramReturnsNothingForNoise(t *testing.T) {
	for _, payload := range [][]byte{nil, {0xc0}, {0xc0, 0, 0, 0, 1, 0xff, 0xff}} {
		if got := SplitQUICDatagram(payload); len(got) != 0 {
			t.Errorf("SplitQUICDatagram returned %d packets for %x", len(got), payload)
		}
	}
}
