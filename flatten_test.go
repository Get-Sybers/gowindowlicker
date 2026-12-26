package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	batch "github.com/Get-Sybers/gopinfo/framework"
)

func stageFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func lineCount(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Count(bytes.TrimRight(b, "\n"), []byte("\n")) + 1
}

// A panic in the parser of one file is the failure of that file, by its name, and the
// others are read.
func TestRunFlatContainsAPanic(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	bad, good := filepath.Join(in, "bad"), filepath.Join(in, "good")
	tool := batch.Tool{
		Name:     "goboom",
		Formats:  []string{"json"},
		Discover: func(*batch.Config) ([]string, error) { return []string{bad, good}, nil },
		Process: func(_ *batch.Config, item, _ string, w io.Writer) (int, error) {
			if _, err := io.WriteString(w, "{}\n"); item != bad {
				return 1, err
			}
			panic("index out of range")
		},
	}
	var buf bytes.Buffer
	code := runFlat(tool, batch.Options{}, env(map[string]string{"GOBOOM_INPUT_DIR": in}), nil,
		out, t.TempDir(), "", "asset", map[string]bool{}, &buf)
	var sum batch.Summary
	if err := json.Unmarshal(buf.Bytes(), &sum); err != nil {
		t.Fatalf("%v: %s", err, buf.String())
	}
	if code != 3 || sum.Processed != 1 || len(sum.Failures) != 1 ||
		sum.Failures[0] != (batch.Failure{Item: bad, Error: "its parser broke: index out of range"}) {
		t.Errorf("exit %d, %+v", code, sum)
	}
	if n := lineCount(t, filepath.Join(out, "asset.jsonl")); n != 1 {
		t.Errorf("%d records, want that of the good file", n)
	}
}

// mergeFlat collapses the runtime's per-item tree into one <out>/<assetID>.jsonl:
// the first touch of a final file this run truncates, a later same-asset pass
// appends (two acquisitions of one disk merge), and a fresh run rebuilds.
func TestMergeFlat(t *testing.T) {
	out := t.TempDir()
	final := filepath.Join(out, "WD-WX11A.jsonl")
	opened := map[string]bool{}

	// pass 1: two per-item files concatenate into the one flat file
	t1 := t.TempDir()
	stageFile(t, filepath.Join(t1, "a", "gorb.jsonl"), "{\"n\":1}\n")
	stageFile(t, filepath.Join(t1, "b", "gorb.jsonl"), "{\"n\":2}\n")
	outs, err := mergeFlat(t1, out, out, "WD-WX11A", opened)
	if err != nil {
		t.Fatal(err)
	}
	if len(outs) != 1 || outs[0] != final {
		t.Fatalf("outs = %v, want [%s]", outs, final)
	}
	if n := lineCount(t, final); n != 2 {
		t.Fatalf("pass 1 lines = %d, want 2", n)
	}

	// pass 2, same asset id: appends — the second acquisition merges, not clobbers
	t2 := t.TempDir()
	stageFile(t, filepath.Join(t2, "c", "gorb.jsonl"), "{\"n\":3}\n")
	if _, err := mergeFlat(t2, out, out, "WD-WX11A", opened); err != nil {
		t.Fatal(err)
	}
	if n := lineCount(t, final); n != 3 {
		t.Fatalf("same-asset append lines = %d, want 3", n)
	}

	// a fresh run (new opened set) truncates and rebuilds to the same content
	if _, err := mergeFlat(t2, out, out, "WD-WX11A", map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if n := lineCount(t, final); n != 1 {
		t.Fatalf("rebuild lines = %d, want 1 (truncate-first-touch)", n)
	}
}

func TestMergeFlatIgnoresPartAndEmpty(t *testing.T) {
	out := t.TempDir()

	// a crashed item the runtime did not rename is not merged
	tp := t.TempDir()
	stageFile(t, filepath.Join(tp, "x", "gorb.jsonl.part"), "{\"torn\":true}\n")
	outs, err := mergeFlat(tp, out, out, "ASSET", map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	if len(outs) != 0 {
		t.Fatalf(".part merged: %v", outs)
	}
	if _, err := os.Stat(filepath.Join(out, "ASSET.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("a flat file was written from only a .part: %v", err)
	}

	// an empty temp (the parser matched nothing) writes nothing
	if outs, err := mergeFlat(t.TempDir(), out, out, "ASSET", map[string]bool{}); err != nil || len(outs) != 0 {
		t.Fatalf("empty temp: outs=%v err=%v", outs, err)
	}
}

// A csv-format run is not concatenable (per-table headers, disjoint schemas), so
// mergeFlat preserves those files verbatim under their relative path rather than
// joining them into a corrupt <asset-id>.csv.
func TestMergeFlatPreservesNonJSONL(t *testing.T) {
	out := t.TempDir()
	tmp := t.TempDir()
	stageFile(t, filepath.Join(tmp, "item1", "srum.csv"), "ts,app\n1,a.exe\n")
	stageFile(t, filepath.Join(tmp, "item1", "sum.csv"), "user,count\nx,3\n") // different schema
	stageFile(t, filepath.Join(tmp, "item1", "goese.jsonl"), "{\"table\":\"srum\"}\n")

	outs, err := mergeFlat(tmp, out, out, "WD-WX11A", map[string]bool{})
	if err != nil {
		t.Fatal(err)
	}
	// the jsonl is flattened; the two csvs are preserved per-item, never merged
	if _, err := os.Stat(filepath.Join(out, "WD-WX11A.jsonl")); err != nil {
		t.Fatalf("jsonl not flattened: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "WD-WX11A.csv")); !os.IsNotExist(err) {
		t.Fatalf("csv files were concatenated into <asset-id>.csv: %v", err)
	}
	for _, rel := range []string{"item1/srum.csv", "item1/sum.csv"} {
		if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("csv not preserved at %s: %v", rel, err)
		}
	}
	if len(outs) != 3 {
		t.Fatalf("outs = %v, want the jsonl plus the two preserved csvs", outs)
	}
}
