package repocheck

import (
	"regexp"
	"strings"
	"testing"
)

// FoxIO deleted `python/` and `rust/` before the pin of `testdata/foxio.pin`, so the
// corpus holds no file under the dead prefixes below. A live citation of one of them names
// a file that no reader finds. Base 8 of `docs/specs/foxio/README.md` names the frozen
// record as the home of both trees, and #874 moved every live citation there.
//
// The two guards of this file fail when a live tracked file cites a corpus path that
// `make corpus` does not write. A dated record keeps the path, because it states what the
// pin held on its date: each file of `docs/audit/`, each released section of
// `CHANGELOG.md`, and each row of the `## Changelog` table of `docs/specs/spec.md`.
//
// Two files are exempt for a different reason. This file names the dead paths. The fetch
// test builds a fake corpus, and it names a dead path to prove that the script writes none.

const deletedReferenceGuardFile = "internal/repocheck/foxio_deleted_reference_citation_test.go"

const corpusFetchTestFile = "internal/repocheck/corpus_fetch_test.go"

// deletedReferencePrefixes are the paths that the pin no longer holds. Each one has no
// trailing slash, so a citation of the bare directory also fails.
var deletedReferencePrefixes = []string{
	"testdata/foxio/" + "python",
	"testdata/foxio/" + "rust",
	"testdata/foxio/reference/" + "python",
	"testdata/foxio/reference/" + "rust",
}

// corpusDirectories maps each corpus directory to the entries that `make corpus` writes
// into it. The reference trees list the top level of FoxIO at the commit of each pin:
// `aaf21130` for `testdata/foxio/reference/` and `16b96d95` for
// `testdata/foxio-record/reference/`. `.fetched` and `.fetched-reading` are the markers of
// `scripts/fetch-corpus.sh`.
var corpusDirectories = map[string][]string{
	"testdata/foxio/": {"pcap", "wireshark", "reference", ".fetched", ".fetched-reading"},
	"testdata/foxio/reference/": {
		"technical_details", "wireshark", "zeek", "LICENSE", "LICENSE-JA4", "License",
		"README.md", "zkg.meta", "ja4plus-mapping.csv", "ja4+_transparent_logo.png",
		"ja4+_white_logo.png",
	},
	"testdata/foxio-record/": {"python", "reference", ".fetched", ".fetched-reading"},
	"testdata/foxio-record/reference/": {
		"technical_details", "wireshark", "zeek", "python", "rust", "pcap", "LICENSE",
		"LICENSE-JA4", "License", "README.md", "zkg.meta", "ja4plus-mapping.csv",
		"ja4+_transparent_logo.png", "ja4+_white_logo.png",
	},
}

// corpusEntryPattern reads one path segment. `License FAQ.md` holds a space, so the
// segment of that file reads `License`.
var corpusEntryPattern = regexp.MustCompile(`^[A-Za-z0-9_.+-]*`)

// liveTextOfDeletedReferenceGuard returns the part of a tracked file that is not a dated
// record. It returns the empty string for a file that is a dated record in full.
func liveTextOfDeletedReferenceGuard(path, text string) string {
	switch {
	case path == deletedReferenceGuardFile, path == corpusFetchTestFile:
		return ""
	case strings.HasPrefix(path, "docs/audit/") && strings.HasSuffix(path, ".md"):
		return ""
	case path == "CHANGELOG.md":
		// The unreleased section ends at the first released section.
		if end := strings.Index(text, "\n## [v"); end >= 0 {
			return text[:end]
		}

		return text
	case path == "docs/specs/spec.md":
		if start := strings.Index(text, "\n## Changelog\n"); start >= 0 {
			return text[:start]
		}

		return text
	}

	return text
}

// liveCorpusLines calls visit once for each line of live text in a tracked file.
func liveCorpusLines(t *testing.T, visit func(path string, number int, line string)) {
	t.Helper()

	for _, path := range trackedFilesForOwnedCounts(t) {
		text := readTrackedFile(path)
		if text == "" {
			continue
		}

		for number, line := range strings.Split(liveTextOfDeletedReferenceGuard(path, text), "\n") {
			visit(path, number+1, line)
		}
	}
}

func TestNoLiveFileCitesTheDeletedPythonAndRustReferencePaths(t *testing.T) {
	liveCorpusLines(t, func(path string, number int, line string) {
		for _, prefix := range deletedReferencePrefixes {
			if strings.Contains(line, prefix) {
				t.Errorf("%s:%d writes %q, and the pin holds no such path; cite testdata/foxio-record/ instead", path, number, prefix)
			}
		}
	})
}

// unknownCorpusEntries returns each segment that line cites under directory and that
// `make corpus` does not write there. An empty segment names the directory itself.
func unknownCorpusEntries(line, directory string, entries []string) []string {
	var unknown []string

	for rest := line; ; {
		index := strings.Index(rest, directory)
		if index < 0 {
			return unknown
		}

		rest = rest[index+len(directory):]
		segment := strings.TrimRight(corpusEntryPattern.FindString(rest), ".")

		if segment != "" && !containsString(entries, segment) {
			unknown = append(unknown, segment)
		}
	}
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}

	return false
}

func TestEveryLiveCorpusCitationNamesAnEntryThatMakeCorpusWrites(t *testing.T) {
	liveCorpusLines(t, func(path string, number int, line string) {
		for directory, entries := range corpusDirectories {
			for _, segment := range unknownCorpusEntries(line, directory, entries) {
				t.Errorf("%s:%d cites %s%s, and make corpus writes no such entry", path, number, directory, segment)
			}
		}
	})
}

func TestTheCorpusCitationGuardRejectsADeletedDirectory(t *testing.T) {
	entries := corpusDirectories["testdata/foxio/"]

	if got := unknownCorpusEntries("`testdata/foxio/python/tls.pcap.json`", "testdata/foxio/", entries); len(got) != 1 || got[0] != "python" {
		t.Errorf("the guard reads %v for a deleted directory, and it must read [python]", got)
	}

	if got := unknownCorpusEntries("`testdata/foxio/pcap.` and `testdata/foxio/`", "testdata/foxio/", entries); len(got) != 0 {
		t.Errorf("the guard reads %v for two present entries, and it must read none", got)
	}
}
