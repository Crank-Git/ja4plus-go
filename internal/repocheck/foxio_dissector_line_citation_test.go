package repocheck

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// #885 — the pin move of #874 shifted the lines of the Wireshark dissector, and sixteen
// explicit citations kept the lines of `16b96d95`. A citation that names
// `testdata/foxio/reference/wireshark/source/packet-ja4.c` reads the main pin, so each line
// it names must hold the text that the sentence describes. A citation of the frozen record
// names `testdata/foxio-record/reference/` and reads `16b96d95`, which no pin move changes.

// dissectorMainPinCitation reads one explicit citation of the dissector at the main pin.
var dissectorMainPinCitation = regexp.MustCompile(
	`testdata/foxio/reference/wireshark/source/packet-ja4\.c:([0-9]+)(?:-([0-9]+))?`)

// dissectorMainPinLines names the text that each cited line of the dissector holds at
// `aaf21130`. A new citation adds one row, which forces its author to read the line.
var dissectorMainPinLines = map[int]string{
	537:  "create_sorted_cookies",
	626:  "ja4h_r(",
	1168: "http_req = field->hfinfo->parent",
	1171: `"http2.headers.method"`,
	1172: "",
	1193: `"http.cookie_pair"`,
	1194: "",
	1195: "g_strsplit",
	1284: "& ~0x1C0",
	1287: "(tcp_flags & 0x012) == 0x002",
	1300: "(tcp_flags & 0x012) == 0x012",
	1317: "tcp_flags == 0x004",
	1413: `hf_ja4l, wmem_strbuf_get_str(display2), "tcp"`,
	1435: `"quic.long.packet_type"`,
	1455: "nstime_is_zero(&conn->timestamp_C)",
	1498: `"ssh.direction"`,
	1657: "hf_ja4x_raw",
	1663: "http_req != -100",
}

func TestEveryLiveCitationOfTheMainPinDissectorNamesALineThatHoldsItsText(t *testing.T) {
	data, err := os.ReadFile("testdata/foxio/reference/wireshark/source/packet-ja4.c")
	if err != nil {
		t.Skip(foxioCorpusAbsentMessage)
	}

	lines := strings.Split(string(data), "\n")

	liveCorpusLines(t, func(path string, number int, line string) {
		if path == "internal/repocheck/foxio_dissector_line_citation_test.go" {
			return
		}

		for _, match := range dissectorMainPinCitation.FindAllStringSubmatch(line, -1) {
			first, _ := strconv.Atoi(match[1])
			last := first

			if match[2] != "" {
				last, _ = strconv.Atoi(match[2])
			}

			for cited := first; cited <= last; cited++ {
				want, known := dissectorMainPinLines[cited]
				switch {
				case !known:
					t.Errorf("%s:%d cites dissector line %d at the main pin, and the table holds no text for it; read the line at `aaf21130` and add a row", path, number, cited)
				case cited > len(lines):
					t.Errorf("%s:%d cites dissector line %d, and the file holds %d lines", path, number, cited, len(lines))
				case !strings.Contains(lines[cited-1], want):
					t.Errorf("%s:%d cites dissector line %d, and that line reads %q instead of %q", path, number, cited, strings.TrimSpace(lines[cited-1]), want)
				}
			}
		}
	})
}

func TestTheDissectorLineTableMatchesTheMainPinFile(t *testing.T) {
	data, err := os.ReadFile("testdata/foxio/reference/wireshark/source/packet-ja4.c")
	if err != nil {
		t.Skip(foxioCorpusAbsentMessage)
	}

	lines := strings.Split(string(data), "\n")

	for line, want := range dissectorMainPinLines {
		if line > len(lines) || !strings.Contains(lines[line-1], want) {
			t.Errorf("table row %d expects %q, and the file differs", line, want)
		}
	}
}
