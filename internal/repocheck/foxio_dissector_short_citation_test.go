package repocheck

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// #899 — the method table of the dissector sat at `packet-ja4.c:1106-1151`, and three files
// cited `:1099` to `:1143` in the short form `wireshark/source/packet-ja4.c:N`. The guard of
// `foxio_dissector_line_citation_test.go` reads the long form alone, so no test caught the
// move. This guard reads the short form in the three files that cite the method table.

// dissectorShortCitation reads one short-form citation of the dissector. A range names its
// two ends, and the guard checks each end.
var dissectorShortCitation = regexp.MustCompile(
	`wireshark/source/packet-ja4\.c:([0-9]+)(?:-([0-9]+))?`)

// dissectorShortCitationFiles names the files that this guard reads.
var dissectorShortCitationFiles = []string{
	"ja4h.go",
	"ja4h_method_table_test.go",
	"docs/specs/foxio/JA4H.md",
}

// dissectorShortCitationLines names the text that each cited line holds at `aaf21130`.
var dissectorShortCitationLines = map[int]string{
	76:   "pref_omit_ja4h_zero_sections",
	487:  "decode_http_lang",
	500:  "Convert a non-alpha character to hex",
	510:  "count < 4",
	518:  "}",
	537:  "create_sorted_cookies",
	542:  `"%s,"`,
	543:  "wmem_strbuf_append_printf",
	626:  "ja4h_r(",
	652:  "char *hash1",
	653:  "G_CHECKSUM_SHA256",
	660:  "zero_hash",
	662:  "%12.12s",
	664:  "data->num_headers",
	1106: "http_method_map[]",
	1107: `"ACL"`,
	1123: `"MKCOL"`,
	1127: `"M-SEARCH"`,
	1149: `"VERSION-CONTROL"`,
	1151: "};",
	1157: `"00"`,
	1160: "g_ascii_strcasecmp",
	1223: `"Cookie"`,
	1227: "ja4h_data.headers",
}

func TestEveryShortCitationOfTheMethodTableFilesNamesALineThatHoldsItsText(t *testing.T) {
	data, err := os.ReadFile("testdata/foxio/reference/wireshark/source/packet-ja4.c")
	if err != nil {
		t.Skip(foxioCorpusAbsentMessage)
	}

	lines := strings.Split(string(data), "\n")

	liveCorpusLines(t, func(path string, number int, line string) {
		listed := false

		for _, file := range dissectorShortCitationFiles {
			listed = listed || path == file
		}

		if !listed {
			return
		}

		for _, match := range dissectorShortCitation.FindAllStringSubmatchIndex(line, -1) {
			// A long-form citation names a corpus path before the match, and the other guard
			// reads it.
			if strings.HasSuffix(line[:match[0]], "testdata/foxio/reference/") ||
				strings.HasSuffix(line[:match[0]], "testdata/foxio-record/reference/") {
				continue
			}

			ends := []string{line[match[2]:match[3]]}
			if match[4] >= 0 {
				ends = append(ends, line[match[4]:match[5]])
			}

			for _, end := range ends {
				cited, _ := strconv.Atoi(end)

				want, known := dissectorShortCitationLines[cited]

				switch {
				case !known:
					t.Errorf("%s:%d cites dissector line %d, and the table holds no text for it; read the line at `aaf21130` and add a row", path, number, cited)
				case cited > len(lines):
					t.Errorf("%s:%d cites dissector line %d, and the file holds %d lines", path, number, cited, len(lines))
				case !strings.Contains(lines[cited-1], want):
					t.Errorf("%s:%d cites dissector line %d, and that line reads %q instead of %q", path, number, cited, strings.TrimSpace(lines[cited-1]), want)
				}
			}
		}
	})
}

func TestTheShortCitationTableMatchesTheMainPinFile(t *testing.T) {
	data, err := os.ReadFile("testdata/foxio/reference/wireshark/source/packet-ja4.c")
	if err != nil {
		t.Skip(foxioCorpusAbsentMessage)
	}

	lines := strings.Split(string(data), "\n")

	for line, want := range dissectorShortCitationLines {
		if line > len(lines) || !strings.Contains(lines[line-1], want) {
			t.Errorf("table row %d expects %q, and the file differs", line, want)
		}
	}
}
