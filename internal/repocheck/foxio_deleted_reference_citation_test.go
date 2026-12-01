package repocheck

import (
	"strings"
	"testing"
)

// FoxIO deleted `python/` and `rust/` before the pin of `testdata/foxio.pin`, so the
// corpus holds no file under the two dead prefixes below. A live citation of either path
// names a file that no reader finds. Base 8 of `docs/specs/foxio/README.md` names the
// frozen record as the home of both trees, and #874 moved every live citation there.
//
// This guard fails when a live tracked file writes one of the two dead prefixes. A dated
// record keeps the prefix, because it states what the pin held on its date: each file of
// `docs/audit/`, each released section of `CHANGELOG.md`, and each row of the
// `## Changelog` table of `docs/specs/spec.md`. This file names the prefixes, so it is
// exempt too.

const deletedReferenceGuardFile = "internal/repocheck/foxio_deleted_reference_citation_test.go"

// deletedReferencePrefixes are the two paths that the pin no longer holds.
var deletedReferencePrefixes = []string{
	"testdata/foxio/reference/" + "python/",
	"testdata/foxio/reference/" + "rust/",
}

// liveTextOfDeletedReferenceGuard returns the part of a tracked file that is not a dated
// record. It returns the empty string for a file that is a dated record in full.
func liveTextOfDeletedReferenceGuard(path, text string) string {
	switch {
	case path == deletedReferenceGuardFile:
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

func TestNoLiveFileCitesTheDeletedPythonAndRustReferencePaths(t *testing.T) {
	for _, path := range trackedFilesForOwnedCounts(t) {
		text := readTrackedFile(path)
		if text == "" {
			continue
		}

		live := liveTextOfDeletedReferenceGuard(path, text)

		for number, line := range strings.Split(live, "\n") {
			for _, prefix := range deletedReferencePrefixes {
				if strings.Contains(line, prefix) {
					t.Errorf("%s:%d writes %q, and the pin holds no such path; cite testdata/foxio-record/reference/ instead", path, number+1, prefix)
				}
			}
		}
	}
}
