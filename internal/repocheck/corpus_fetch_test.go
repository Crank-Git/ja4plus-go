package repocheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The corpus fetch is a build gate, and no Go code reads it at run time. These tests hold
// the gate, so that a later edit cannot drop it without a failure.
//
// Every test here runs the script against a local archive. The corpus is FoxIO-licensed
// material, so no test commits a fetched file.
//
// One test resolves the name `corpus.invalid`. RFC 2606 reserves the `.invalid` top-level
// domain, so that name cannot exist and the lookup fails. No test reaches a real host.

// requireCorpusFetchTools skips the test when a program the script needs is absent.
func requireCorpusFetchTools(t *testing.T) {
	t.Helper()

	for _, program := range []string{"bash", "curl", "tar"} {
		if _, err := exec.LookPath(program); err != nil {
			t.Skipf("%s is absent: %v", program, err)
		}
	}
}

// newCorpusFetchRoot returns a temporary repository root that holds the script and the
// pin. The script writes the corpus below that root, so a test never touches the real
// `testdata/foxio/`.
func newCorpusFetchRoot(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	for path, mode := range map[string]os.FileMode{
		"scripts/fetch-corpus.sh":   0o755,
		"testdata/foxio.pin":        0o644,
		"testdata/foxio-record.pin": 0o644,
	} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}

		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(path)), 0o755); err != nil {
			t.Fatalf("create the directory for %s: %v", path, err)
		}

		if err := os.WriteFile(filepath.Join(root, path), content, mode); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	return root
}

// newCorpusArchive returns the path of a gzip archive that holds the corpus and the
// reference. The archive has one top directory, as the FoxIO archive does.
func newCorpusArchive(t *testing.T) string {
	t.Helper()

	return newCorpusArchiveWithout(t, "")
}

// newCorpusArchiveWithout returns the same archive without one path. It builds the case
// where FoxIO moved a file or a directory that a reading cites. A directory name omits
// every file below it, and the empty name omits nothing.
func newCorpusArchiveWithout(t *testing.T, omitted string) string {
	t.Helper()

	files := map[string]string{
		"pcap/tls12.pcap":                          "capture",
		"pcap/dhcp.pcapng":                         "capture",
		"python/test/testdata/tls12.pcap.json":     "[]",
		"wireshark/test/testdata/dhcp.pcapng.json": "[]",
		"python/test/test_ja4_output.py":           "the per-stream harness",
		"python/ja4.py":                            "the per-stream reference",
		"wireshark/test/test_tshark_output.py":     "the per-packet harness",
		"wireshark/source/packet-ja4.c":            "the per-packet reference",
		"zeek/src/ja4t.cc":                         "the Zeek reference",
		"rust/ja4/src/tls.rs":                      "the Rust reference",
		"technical_details/JA4.png":                "the JA4 image",
		"README.md":                                "the archive holds more than the corpus",
	}

	for name := range files {
		if omitted != "" && (name == omitted || strings.HasPrefix(name, omitted+"/")) {
			delete(files, name)
		}
	}

	return newArchiveOfFiles(t, files)
}

// newArchiveOfFiles returns the path of a gzip archive that holds the files. The archive
// has one top directory, as the FoxIO archive does.
func newArchiveOfFiles(t *testing.T, files map[string]string) string {
	t.Helper()

	stage := t.TempDir()
	top := filepath.Join(stage, "ja4-fixture")

	for name, content := range files {
		path := filepath.Join(top, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create the directory for %s: %v", name, err)
		}

		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	archive := filepath.Join(stage, "corpus.tar.gz")
	command := exec.Command("tar", "-czf", archive, "-C", stage, "ja4-fixture")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build the archive: %v\n%s", err, output)
	}

	return archive
}

// runFetchCorpus runs the script below the root and returns the combined output.
//
// The environment of the test process can already hold `JA4PLUS_CORPUS_URL`. A C library
// reads the first entry that matches, so the function removes that entry before it appends
// the URL of the test. An inherited entry would send the script to the network.
func runFetchCorpus(t *testing.T, root string, url string) (string, error) {
	t.Helper()

	environment := []string{}
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "JA4PLUS_CORPUS_URL=") {
			environment = append(environment, entry)
		}
	}

	command := exec.Command("bash", filepath.Join(root, "scripts", "fetch-corpus.sh"))
	command.Env = append(environment, "JA4PLUS_CORPUS_URL="+url)
	output, err := command.CombinedOutput()

	return string(output), err
}

// fileURL returns the `file:` URL that curl reads for a local path.
func fileURL(path string) string {
	return "file://" + path
}

func TestFoxioPinNamesOneFullCommitHash(t *testing.T) {
	for _, path := range []string{"testdata/foxio.pin", "testdata/foxio-record.pin"} {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}

		pin := strings.TrimSpace(string(content))
		if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(pin) {
			t.Errorf("%s holds %q, and FR-conformance-1 names one full commit hash", path, pin)
		}
	}
}

// corpusCacheKeys returns every corpus cache key that the workflow names. The
// `conformance` job and the `coverage` job each restore the corpus, so the workflow names
// two keys, and a test that read the first key alone would leave the second unheld. It
// fails the test when the workflow names no such key.
func corpusCacheKeys(t *testing.T, workflow string) []string {
	t.Helper()

	matches := regexp.MustCompile(`(?m)^[ \t]*key:[ \t]*(foxio-corpus.*)$`).FindAllStringSubmatch(workflow, -1)
	if len(matches) == 0 {
		t.Fatalf(".github/workflows/ci.yml names no corpus cache key")
	}

	keys := make([]string, 0, len(matches))
	for _, match := range matches {
		keys = append(keys, strings.TrimSpace(match[1]))
	}

	return keys
}

// FR-conformance-37 — the cache key reads the hash of `scripts/fetch-corpus.sh`, because
// that script decides which directories a complete corpus holds. `actions/cache@v4` writes
// no entry when the key matches an entry that already exists, and GitHub states that the
// content of an entry never changes. #165 added `testdata/foxio/reference/` and moved no
// pin, so every run restored a corpus that the script rejects, downloaded the archive
// again, and wrote nothing back. The hash moves the key on the commit that changes the
// layout, and the key needs no version number that a reader must remember.
func TestTheCorpusCacheKeyReadsTheHashOfTheFetchScript(t *testing.T) {
	for _, key := range corpusCacheKeys(t, readRepoFile(t, ".github/workflows/ci.yml")) {
		if !strings.Contains(key, "hashFiles('scripts/fetch-corpus.sh')") {
			t.Errorf("the corpus cache key is %q, and it reads no hash of scripts/fetch-corpus.sh", key)
		}
	}
}

// FR-conformance-37 — the cache key reads the pinned commit, so a pin move misses the
// cache and the next run fetches the corpus of the new commit.
func TestTheCorpusCacheKeyReadsThePinnedCommit(t *testing.T) {
	for _, key := range corpusCacheKeys(t, readRepoFile(t, ".github/workflows/ci.yml")) {
		if !strings.Contains(key, "steps.pin.outputs.commit") {
			t.Errorf("the corpus cache key is %q, and it reads no pinned commit", key)
		}
	}
}

// FR-conformance-37 — the cache key reads the record pin of #874, so a move of
// `testdata/foxio-record.pin` misses the cache and the next run fetches the record corpus.
func TestTheCorpusCacheKeyReadsTheRecordPinnedCommit(t *testing.T) {
	for _, key := range corpusCacheKeys(t, readRepoFile(t, ".github/workflows/ci.yml")) {
		if !strings.Contains(key, "steps.pin.outputs.record") {
			t.Errorf("the corpus cache key is %q, and it reads no record pinned commit", key)
		}
	}
}

func TestFetchCorpusWritesTheCapturesAndTheVectors(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t)))
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, output)
	}

	for _, path := range []string{
		"testdata/foxio/pcap/tls12.pcap",
		"testdata/foxio/pcap/dhcp.pcapng",
		"testdata/foxio-record/python/tls12.pcap.json",
		"testdata/foxio/wireshark/dhcp.pcapng.json",
	} {
		if _, statErr := os.Stat(filepath.Join(root, path)); statErr != nil {
			t.Errorf("%s is absent: %v\n%s", path, statErr, output)
		}
	}
}

// FR-conformance-38 — `.claude/rules/rulings.md` requires a reading to cite a file and a
// line at the pinned commit. #165 found that no FoxIO source file reached the corpus, so
// the citation of #41 was unverifiable here. The reference tree holds the cited paths
// below `testdata/foxio/reference/`, under the names the FoxIO repository uses.
func TestFetchCorpusWritesTheReferenceTreeUnderTheFoxioPaths(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t)))
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, output)
	}

	for _, path := range []string{
		"testdata/foxio/reference/technical_details/JA4.png",
		"testdata/foxio/reference/wireshark/test/test_tshark_output.py",
		"testdata/foxio/reference/wireshark/source/packet-ja4.c",
		"testdata/foxio/reference/zeek/src/ja4t.cc",
		"testdata/foxio-record/reference/python/test/test_ja4_output.py",
		"testdata/foxio-record/reference/python/ja4.py",
		"testdata/foxio-record/reference/rust/ja4/src/tls.rs",
	} {
		if _, statErr := os.Stat(filepath.Join(root, path)); statErr != nil {
			t.Errorf("%s is absent: %v\n%s", path, statErr, output)
		}
	}
}

// #801 — a corpus that the script of #797 wrote holds a `.fetched` file that names the pin
// and a reference tree from a second commit. The `.fetched-reading` file marks that tree,
// and the script fetches once more rather than keep a reference tree of the wrong commit.
func TestFetchCorpusFetchesAgainWhenAReadingPinWroteTheReferenceTree(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	archive := newCorpusArchive(t)
	if output, err := runFetchCorpus(t, root, fileURL(archive)); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, output)
	}

	marker := filepath.Join(root, "testdata", "foxio", ".fetched-reading")
	if err := os.WriteFile(marker, []byte("27f0cbf9fd3000c072f82a0f7d0361dc99acf6c8\n"), 0o644); err != nil {
		t.Fatalf("write the marker of the reading pin: %v", err)
	}

	output, err := runFetchCorpus(t, root, fileURL(archive))
	if err != nil {
		t.Fatalf("the second run failed: %v\n%s", err, output)
	}
	if strings.Contains(output, "the corpus is present at "+readTrimmedFile(t, "testdata/foxio.pin")) {
		t.Errorf("the second run kept a reference tree that the reading pin wrote:\n%s", output)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Errorf("the second run left testdata/foxio/.fetched-reading in place\n%s", output)
	}
}

// FR-conformance-38 — the script stops when the archive holds no path that a reading
// cites. A reference tree that silently lost one such path would break a reading
// in `docs/specs/foxio/` and report success.
//
// Each case omits one path of the `cited` list of `scripts/fetch-corpus.sh`, so the test
// fails when a later edit drops a path from that list or narrows it. #797 once narrowed
// `zeek` to `zeek/ja4t/main.zeek`, and the readings cite every Zeek file.
func TestFetchCorpusFailsWhenACitedReferencePathIsAbsent(t *testing.T) {
	requireCorpusFetchTools(t)

	for _, omitted := range []string{
		"technical_details",
		"python/ja4.py",
		"python/test/test_ja4_output.py",
		"wireshark/source/packet-ja4.c",
		"wireshark/test/test_tshark_output.py",
		"zeek",
		"rust",
	} {
		t.Run(omitted, func(t *testing.T) {
			root := newCorpusFetchRoot(t)
			output, err := runFetchCorpus(t, root, fileURL(newCorpusArchiveWithout(t, omitted)))
			if err == nil {
				t.Fatalf("the script reported success without %s:\n%s", omitted, output)
			}

			if !strings.Contains(output, "holds no "+omitted+". ") {
				t.Errorf("the failure message does not name %s:\n%s", omitted, output)
			}
		})
	}
}

// FR-conformance-39 — the corpus holds one copy of each capture and of each vector. A
// second copy below `reference/` would let a reader compare the corpus with itself.
func TestFetchCorpusWritesOneCopyOfEachCaptureAndVector(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t)))
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, output)
	}

	// The absence check below passes for a corpus that holds no reference tree at all, so
	// this check states that the reference tree is present first.
	reference := filepath.Join(root, "testdata", "foxio", "reference")
	if _, statErr := os.Stat(reference); statErr != nil {
		t.Fatalf("the reference tree is absent: %v\n%s", statErr, output)
	}

	for _, path := range []string{
		"testdata/foxio/reference/pcap",
		"testdata/foxio/reference/wireshark/test/testdata",
		"testdata/foxio-record/reference/python/test/testdata",
	} {
		if _, statErr := os.Stat(filepath.Join(root, path)); statErr == nil {
			t.Errorf("%s is present, and the corpus holds that content once\n%s", path, output)
		}
	}
}

// FR-conformance-40 — a corpus that an earlier version of the script wrote holds the
// pinned commit and no reference tree. The script fetches again for that corpus, because
// the commit alone does not report a complete corpus.
func TestFetchCorpusFetchesAgainWhenTheReferenceTreeIsAbsent(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	archive := fileURL(newCorpusArchive(t))
	if output, err := runFetchCorpus(t, root, archive); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, output)
	}

	reference := filepath.Join(root, "testdata", "foxio", "reference")
	if err := os.RemoveAll(reference); err != nil {
		t.Fatalf("remove the reference tree: %v", err)
	}

	output, err := runFetchCorpus(t, root, archive)
	if err != nil {
		t.Fatalf("the second run failed: %v\n%s", err, output)
	}

	if _, statErr := os.Stat(filepath.Join(reference, "technical_details", "JA4.png")); statErr != nil {
		t.Errorf("the second run wrote no reference tree: %v\n%s", statErr, output)
	}
}

func TestFetchCorpusRecordsThePinnedCommitInTheFetchedFile(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t)))
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, output)
	}

	pin := readTrimmedFile(t, filepath.Join(root, "testdata", "foxio.pin"))
	fetched := readTrimmedFile(t, filepath.Join(root, "testdata", "foxio", ".fetched"))
	if fetched != pin {
		t.Errorf("testdata/foxio/.fetched holds %q, and testdata/foxio.pin holds %q", fetched, pin)
	}
}

// The second run must read `.fetched` and stop. The test removes the archive first, so a
// download of any kind fails the run.
func TestFetchCorpusDownloadsNothingWhenTheFetchedCommitMatchesThePin(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	archive := newCorpusArchive(t)
	if output, err := runFetchCorpus(t, root, fileURL(archive)); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, output)
	}

	if err := os.Remove(archive); err != nil {
		t.Fatalf("remove the archive: %v", err)
	}

	output, err := runFetchCorpus(t, root, fileURL(archive))
	if err != nil {
		t.Fatalf("the second run failed: %v\n%s", err, output)
	}

	if !strings.Contains(output, "downloads nothing") {
		t.Errorf("the second run does not report that it downloads nothing:\n%s", output)
	}
}

// FR-conformance-9 names the network in the failure message. The host `corpus.invalid`
// never resolves, because RFC 2606 reserves the `.invalid` name. The test moves the pin
// after the first run, because a moved pin is the case that starts a second download.
//
// A runner that drops a name request instead of a refusal makes this test wait for the
// connect timeout of the script, which is 30 seconds. The test still reports the same
// result.
func TestFetchCorpusNamesTheNetworkWhenItCannotReachTheReference(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	if output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t))); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, output)
	}

	movedPin := "0123456789abcdef0123456789abcdef01234567\n"
	if err := os.WriteFile(filepath.Join(root, "testdata", "foxio.pin"), []byte(movedPin), 0o644); err != nil {
		t.Fatalf("move the pin: %v", err)
	}

	output, err := runFetchCorpus(t, root, "https://corpus.invalid/corpus.tar.gz")
	if err == nil {
		t.Fatalf("the script reported success without the reference:\n%s", output)
	}

	if !strings.Contains(output, "network") {
		t.Errorf("the failure message does not name the network:\n%s", output)
	}

	// The failed run must leave the corpus of the first run in place.
	if _, statErr := os.Stat(filepath.Join(root, "testdata", "foxio", "pcap", "tls12.pcap")); statErr != nil {
		t.Errorf("the failed run removed the corpus: %v", statErr)
	}
}

// A moved pin is the case that starts a second download. The fetched file must then name
// the new commit, so that a later run does not read a corpus of two commits.
func TestFetchCorpusUpdatesTheFetchedFileWhenThePinMoves(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	archive := fileURL(newCorpusArchive(t))
	if output, err := runFetchCorpus(t, root, archive); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, output)
	}

	movedPin := "0123456789abcdef0123456789abcdef01234567"
	pinPath := filepath.Join(root, "testdata", "foxio.pin")
	if err := os.WriteFile(pinPath, []byte(movedPin+"\n"), 0o644); err != nil {
		t.Fatalf("move the pin: %v", err)
	}

	output, err := runFetchCorpus(t, root, archive)
	if err != nil {
		t.Fatalf("the run after the moved pin failed: %v\n%s", err, output)
	}

	fetched := readTrimmedFile(t, filepath.Join(root, "testdata", "foxio", ".fetched"))
	if fetched != movedPin {
		t.Errorf("testdata/foxio/.fetched holds %q, and the moved pin holds %q", fetched, movedPin)
	}
}

// readTrimmedFile returns the content of the file without the surrounding space.
func readTrimmedFile(t *testing.T, path string) string {
	t.Helper()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return strings.TrimSpace(string(content))
}

// #874 — the record pin names the commit before FoxIO deleted `python/` and `rust/`. The
// maintainer ruled on 2026-12-01 UTC to keep the per-stream vectors as a frozen record, so the
// record pin never equals the main pin.
func TestFoxioRecordPinNamesTheFrozenRecordCommit(t *testing.T) {
	const record = "16b96d95c220762cf658f67d678cda2aac95c81e"

	if pin := readTrimmedFile(t, "testdata/foxio-record.pin"); pin != record {
		t.Errorf("testdata/foxio-record.pin holds %q, and #874 names %q", pin, record)
	}

	if main := readTrimmedFile(t, "testdata/foxio.pin"); main == record {
		t.Errorf("testdata/foxio.pin holds the record commit, and FoxIO deleted python/ and rust/ after it")
	}

	if _, err := os.Stat("testdata/foxio-next.pin"); err == nil {
		t.Errorf("testdata/foxio-next.pin exists, and #874 removed the second pin of #875")
	}
}

// #874 — the record corpus holds the per-stream vectors and the reference tree, and it holds
// no capture and no per-packet vector, because the main corpus holds those.
func TestFetchCorpusWritesTheRecordCorpusUnderTheFoxioRecordPath(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t)))
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, output)
	}

	for _, path := range []string{"testdata/foxio-record/pcap", "testdata/foxio-record/wireshark", "testdata/foxio/python"} {
		if _, statErr := os.Stat(filepath.Join(root, path)); statErr == nil {
			t.Errorf("%s exists, and each directory belongs to one corpus alone", path)
		}
	}

	for _, path := range []string{
		"testdata/foxio-record/python/tls12.pcap.json",
		"testdata/foxio-record/reference/rust/ja4/src/tls.rs",
		"testdata/foxio-record/reference/python/ja4.py",
	} {
		if _, statErr := os.Stat(filepath.Join(root, path)); statErr != nil {
			t.Errorf("%s is absent: %v\n%s", path, statErr, output)
		}
	}
}

// #874 — each corpus records its own commit, so the record pin never moves the first.
func TestFetchCorpusRecordsEachPinInItsOwnFetchedFile(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	record := "0123456789abcdef0123456789abcdef01234567"
	if err := os.WriteFile(filepath.Join(root, "testdata", "foxio-record.pin"), []byte(record+"\n"), 0o644); err != nil {
		t.Fatalf("write the record pin: %v", err)
	}

	output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t)))
	if err != nil {
		t.Fatalf("the script failed: %v\n%s", err, output)
	}

	main := readTrimmedFile(t, filepath.Join(root, "testdata", "foxio.pin"))
	if got := readTrimmedFile(t, filepath.Join(root, "testdata", "foxio", ".fetched")); got != main {
		t.Errorf("testdata/foxio/.fetched holds %q, and the main pin holds %q", got, main)
	}

	if got := readTrimmedFile(t, filepath.Join(root, "testdata", "foxio-record", ".fetched")); got != record {
		t.Errorf("testdata/foxio-record/.fetched holds %q, and the record pin holds %q", got, record)
	}
}

// #874 — a corpus at the pinned commit downloads nothing, the record corpus included.
func TestFetchCorpusDownloadsNothingForTheRecordCorpusAtItsPin(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	if output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t))); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, output)
	}

	output, err := runFetchCorpus(t, root, "file:///nonexistent/corpus.tar.gz")
	if err != nil {
		t.Fatalf("the second run reached the network: %v\n%s", err, output)
	}
}

// #874 — a moved record pin fetches the record corpus again and leaves the first alone.
func TestFetchCorpusFetchesTheRecordCorpusAgainWhenItsPinMoves(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	archive := fileURL(newCorpusArchive(t))
	if output, err := runFetchCorpus(t, root, archive); err != nil {
		t.Fatalf("the first run failed: %v\n%s", err, output)
	}

	moved := "0123456789abcdef0123456789abcdef01234567"
	if err := os.WriteFile(filepath.Join(root, "testdata", "foxio-record.pin"), []byte(moved+"\n"), 0o644); err != nil {
		t.Fatalf("move the record pin: %v", err)
	}

	if output, err := runFetchCorpus(t, root, archive); err != nil {
		t.Fatalf("the run after the moved pin failed: %v\n%s", err, output)
	}

	if got := readTrimmedFile(t, filepath.Join(root, "testdata", "foxio-record", ".fetched")); got != moved {
		t.Errorf("testdata/foxio-record/.fetched holds %q, and the moved pin holds %q", got, moved)
	}
}

// #874 — a missing record pin stops the script and names the file.
func TestFetchCorpusNamesTheRecordPinWhenItIsAbsent(t *testing.T) {
	requireCorpusFetchTools(t)

	root := newCorpusFetchRoot(t)
	if err := os.Remove(filepath.Join(root, "testdata", "foxio-record.pin")); err != nil {
		t.Fatalf("remove the record pin: %v", err)
	}

	output, err := runFetchCorpus(t, root, fileURL(newCorpusArchive(t)))
	if err == nil || !strings.Contains(output, "foxio-record.pin") {
		t.Errorf("the script must fail and name foxio-record.pin, got err %v\n%s", err, output)
	}
}

// #874 — the conformance file of the root package names the record corpus once, and the path
// matches the one the fetch script writes. The per-stream comparison reads that constant.
func TestTheConformanceFilesNameTheRecordCorpusDirectory(t *testing.T) {
	source := readRepoFile(t, "conformance_test.go")
	if !strings.Contains(source, `conformanceRecordCorpusDir = "testdata/foxio-record"`) {
		t.Errorf("conformance_test.go declares no conformanceRecordCorpusDir = \"testdata/foxio-record\"")
	}

	if !strings.Contains(readRepoFile(t, ".gitignore"), "testdata/foxio-record/") {
		t.Errorf(".gitignore holds testdata/foxio-record/ in git, and the corpus is FoxIO-licensed")
	}
}
