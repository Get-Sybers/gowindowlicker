package main

// imageitem_test proves the parsers run ON a disk image: a stub gomount
// (GOMOUNT_BIN) stands in for the real decoder and drops one Recycle Bin $I
// record where a materialised recyclebin set would put it; the sweep and a
// sub-tool run then find it through the ordinary batch loop, write the
// records under <OUT_DIR>/…/<image>/, and leave no scratch behind.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/gopinfo/diskimage"
	batch "github.com/Get-Sybers/gopinfo/framework"
)

// gomountStub writes an executable that parses --out and stages the record
// file at $STUB_SRC under it; it prints a summary line like the real thing.
func gomountStub(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "record.bin")
	if err := os.WriteFile(src, v2Record(`C:\Users\x\y.pdf`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STUB_SRC", src)
	stub := filepath.Join(dir, "gomount")
	script := `#!/bin/sh
out=""
sets=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="$2"; shift ;;
    --set) sets="$sets $2"; shift ;;
  esac
  shift
done
[ -n "$out" ] || exit 2
mkdir -p "$out/\$Recycle.Bin/S-1-5-21-1"
cp "$STUB_SRC" "$out/\$Recycle.Bin/S-1-5-21-1/\$I3XKCd7.pdf"
printf '%s\n' "$sets" > "$out/.sets"
echo '{"tool":"gomount","subtool":"materialise","status":"ok","exit":0}'
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return stub
}

func TestLickRunsOnImage(t *testing.T) {
	stub := gomountStub(t)
	in, out, work := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(in, "disk.vmdk"), []byte("KDMV"), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	code := run(nil, env(map[string]string{
		"GOMOUNT_BIN":              stub,
		"GOWINDOWLICKER_INPUT_DIR": in, "GOWINDOWLICKER_OUT_DIR": out,
		"GOWINDOWLICKER_WORK_DIR": work, "GOWINDOWLICKER_IMAGE": "disk.vmdk",
		"GORE_BATCH": goreBatch(t),
	}), &buf)
	var sum lickSummary
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &sum); err != nil {
		t.Fatalf("summary: %v: %s", err, buf.String())
	}
	if code != 0 && code != 3 { // 3: parsers whose set is empty report nothing
		t.Fatalf("exit %d: %s", code, buf.String())
	}
	if len(sum.Images) != 1 || sum.Images[0] != "disk.vmdk" {
		t.Fatalf("images = %v", sum.Images)
	}
	// flat: one file per (subtool, asset), named by the asset id — this stub
	// writes no manifest, so the fallback is the image item name.
	if _, err := os.Stat(filepath.Join(out, "gorb", "disk.vmdk.jsonl")); err != nil {
		t.Fatalf("gorb flat output missing: %v", err)
	}
	if nested, _ := filepath.Glob(filepath.Join(out, "gorb", "*", "gorb.jsonl")); len(nested) != 0 {
		t.Fatalf("per-item nesting not flattened: %v", nested)
	}
	// the scratch tree is gone
	entries, _ := os.ReadDir(work)
	if len(entries) != 0 {
		t.Fatalf("scratch left behind: %v", entries)
	}
	// the sweep pulled the one union set
	for _, ss := range sum.Subtools {
		if ss.Subtool != "disk.vmdk" {
			t.Fatalf("sub-run not attributed to the image: %+v", ss)
		}
	}
}

func TestSubtoolRunsOnImage(t *testing.T) {
	stub := gomountStub(t)
	in, out, work := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(in, "host.E01"), []byte("EVF"), 0o644); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	code := run([]string{"gorb"}, env(map[string]string{
		"GOMOUNT_BIN":    stub,
		"GORB_INPUT_DIR": in, "GORB_OUT_DIR": out, "GORB_WORK_DIR": work, "GORB_IMAGE": "host.E01",
	}), &buf)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, buf.String())
	}
	// flat: <out>/<asset-id>.jsonl — the stub writes no manifest, so the fallback
	// is the image item name.
	if _, err := os.Stat(filepath.Join(out, "host.E01.jsonl")); err != nil {
		t.Fatalf("gorb flat output not at <out>/<asset-id>.jsonl: %v", err)
	}
	if entries, _ := os.ReadDir(work); len(entries) != 0 {
		t.Fatalf("scratch left behind: %v", entries)
	}
}

// gomountOfImage writes a gomount that takes the image itself for the only artefact on
// it, one in the Recycle Bin.
func gomountOfImage(t *testing.T) string {
	t.Helper()
	stub := filepath.Join(t.TempDir(), "gomount")
	script := `#!/bin/sh
for image in "$@"; do :; done
while [ $# -gt 0 ]; do
  case "$1" in --out) out="$2" ;; esac
  shift
done
mkdir -p "$out/\$Recycle.Bin/S-1-5-21-1"
cp "$image" "$out/\$Recycle.Bin/S-1-5-21-1/\$IABCDEF.pdf"
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return stub
}

// Images whose names fold to one keep their evidence apart, and each is called the same
// in a run of its own as in one over all.
func TestImagesOfOneFoldedName(t *testing.T) {
	stub := gomountOfImage(t)
	in := t.TempDir()
	images := []string{"a b.E01", "a_b.E01", "é.raw", "è.raw", "other.vmdk"}
	for _, name := range images {
		if err := os.WriteFile(filepath.Join(in, name), v2Record(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// files runs the tool and tells for each image which files have its record
	files := func(args []string, prefix, image string) map[string]string {
		t.Helper()
		out := t.TempDir()
		var buf bytes.Buffer
		if code := run(args, env(map[string]string{
			"GOMOUNT_BIN": stub, prefix + "_INPUT_DIR": in, prefix + "_OUT_DIR": out,
			prefix + "_WORK_DIR": t.TempDir(), prefix + "_IMAGE": image, "GORE_BATCH": goreBatch(t),
		}), &buf); code != 0 {
			t.Fatalf("exit %d: %.400s", code, buf.String())
		}
		of := map[string]string{}
		if err := filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || d.Name() == filepath.Base(in)+".jsonl" { // that of the loose files
				return err
			}
			b, err := os.ReadFile(p)
			for line := range bytes.Lines(b) {
				var r struct{ FileName string }
				if err := json.Unmarshal(line, &r); err != nil {
					t.Errorf("%s: %v", p, err)
				}
				of[r.FileName] += d.Name()
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return of
	}

	all := files(nil, "GOWINDOWLICKER", "")
	owner := map[string]string{}
	for _, image := range images {
		file := all[image]
		if before, taken := owner[file]; file == "" || taken {
			t.Errorf("the record of %q is in %q, with that of %q", image, file, before)
		}
		owner[file] = image
		for _, alone := range []map[string]string{
			files(nil, "GOWINDOWLICKER", image), files([]string{"gorb"}, "GORB", image),
			files([]string{"gorb"}, "GORB", in+"/./"+image), // by another path
		} {
			if len(alone) != 1 || alone[image] != file {
				t.Errorf("alone, %q has %v, and %q in a run over all", image, alone, file)
			}
		}
	}
	if all["other.vmdk"] != "other.vmdk.jsonl" {
		t.Errorf("an image that shares its name with none is called %q", all["other.vmdk"])
	}
}

// CSV files are not merged. Those of two images have the same paths, and both are there.
func TestImagesInCSV(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	for _, name := range []string{"one.raw", "two.raw"} {
		if err := os.WriteFile(filepath.Join(in, name), v2Record(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if code := run(nil, env(map[string]string{
		"GOMOUNT_BIN": gomountOfImage(t), "GOWINDOWLICKER_INPUT_DIR": in, "GOWINDOWLICKER_OUT_DIR": out,
		"GOWINDOWLICKER_WORK_DIR": t.TempDir(), "GORE_BATCH": goreBatch(t), "GORB_FORMAT": "csv",
	}), &buf); code != 0 {
		t.Fatalf("exit %d: %.400s", code, buf.String())
	}
	for _, name := range []string{"one.raw", "two.raw"} {
		b, err := os.ReadFile(filepath.Join(out, "gorb", name, "$Recycle.Bin_S-1-5-21-1_$IABCDEF.pdf", "gorb.csv"))
		if err != nil || !strings.Contains(string(b), "$I,"+name+",") {
			t.Errorf("%s: %q (%v)", name, b, err)
		}
	}
}

// gomount ends with 3 when it could not read all artefacts. What it could is parsed, and
// the run says that some is missing; with nothing pulled the image has failed.
func TestImageReadInPart(t *testing.T) {
	in := t.TempDir()
	if err := os.WriteFile(filepath.Join(in, "disk.raw"), v2Record("disk"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args, prefix  string
		processed     int // by gomount
		records, exit int
	}{
		{"", "GOWINDOWLICKER", 1, 1, 3},
		{"", "GOWINDOWLICKER", 0, 0, 3},
		{"gorb", "GORB", 1, 1, 3},
		{"gorb", "GORB", 0, 0, 2},
		{"gole", "GOLE", 1, 0, 3}, // which finds nothing for itself
	} {
		stub := gomountOfImage(t)
		script, err := os.ReadFile(stub)
		if err != nil {
			t.Fatal(err)
		}
		script = fmt.Appendf(script, `echo '{"processed":%d,"failures":[{"item":"x","error":"2 file(s) failed"}],"exit":3}'
exit 3
`, tc.processed)
		if err := os.WriteFile(stub, script, 0o755); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		code := run(strings.Fields(tc.args), env(map[string]string{
			"GOMOUNT_BIN": stub, tc.prefix + "_INPUT_DIR": in, tc.prefix + "_OUT_DIR": t.TempDir(),
			tc.prefix + "_WORK_DIR": t.TempDir(), tc.prefix + "_IMAGE": "disk.raw", "GORE_BATCH": goreBatch(t),
		}), &buf)
		var sum struct {
			Records, Exit int
			Error         string
			Failures      []batch.Failure
		}
		if err := json.Unmarshal(buf.Bytes(), &sum); err != nil {
			t.Fatalf("%v: %.400s", err, buf.String())
		}
		said := sum.Error
		for _, f := range sum.Failures {
			said += f.Error
		}
		if code != tc.exit || sum.Exit != tc.exit || sum.Records != tc.records || !strings.Contains(said, "exit status 3") {
			t.Errorf("%+v: exit %d, %+v", tc, code, sum)
		}
	}
}

func TestImageSelectionRejectsParts(t *testing.T) {
	stub := gomountStub(t)
	in := t.TempDir()
	for _, name := range []string{"disk-flat.vmdk", "disk-s002.vmdk", "host.E02", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(in, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := diskimage.SelectedImages(in, name); err == nil {
			t.Errorf("diskimage.SelectedImages(%q) accepted a part of another image / a non-image", name)
		}
	}
	_ = stub
}

func TestImageSelectionErrors(t *testing.T) {
	stub := gomountStub(t)
	in, out := t.TempDir(), t.TempDir()
	var buf bytes.Buffer
	code := run(nil, env(map[string]string{
		"GOMOUNT_BIN":              stub,
		"GOWINDOWLICKER_INPUT_DIR": in, "GOWINDOWLICKER_OUT_DIR": out,
		"GOWINDOWLICKER_WORK_DIR": t.TempDir(), "GOWINDOWLICKER_IMAGE": "missing.vmdk",
	}), &buf)
	if code != 2 || !strings.Contains(buf.String(), "config_error") {
		t.Fatalf("missing image: exit %d: %s", code, buf.String())
	}
}

func TestImageItemRules(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"disk.vmdk", true}, {"disk-flat.vmdk", false}, {"disk-s001.vmdk", false},
		{"host.E01", true}, {"host.E02", false}, {"host.EAA", false}, {"host.Ex01", true},
		{"vm.vhdx", true}, {"vm.qcow2", true}, {"notes.txt", false},
		{"installer.dmg", true}, {"backup.sparseimage", true}, {"Installer.DMG", true},
	} {
		if got := diskimage.IsImageItem(tc.name); got != tc.want {
			t.Errorf("diskimage.IsImageItem(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
	if got := diskimage.ImageItemName("/in", "/in/VM files/disk 1.vmdk"); got != "VM_files_disk_1.vmdk" {
		t.Errorf("imageItemName: %q", got)
	}
}
