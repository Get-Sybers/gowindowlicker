package live

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/contain"
	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	nt "github.com/Get-Sybers/gowindowlicker/internal/ntfstest"
)

const cluster = 1024

// volume builds an NTFS volume: $MFT has two parts, the second told of in a record of
// its own, and there are files of every kind of storage.
func volume() []byte {
	const (
		table  = 4  // the cluster of the first 16 file records
		table2 = 32 // and that of the others
		index  = 48 // of the folder Prefetch
		data   = 52
	)
	v := make([]byte, 80*cluster)
	copy(v[3:], "NTFS    ")
	binary.LittleEndian.PutUint16(v[11:], 512)
	v[13] = cluster / 512
	binary.LittleEndian.PutUint64(v[40:], 2048) // sectors; go-ntfs takes no volume of less than 1024
	binary.LittleEndian.PutUint64(v[48:], table)
	v[64] = 0xF6 // 2^10 bytes for a file record
	v[510], v[511] = 0x55, 0xAA

	name := func(parent uint64, name string, space byte) []byte {
		return nt.Resident(nt.FileName, "", nt.Name(parent, name, space))
	}
	entry := func(file, parent uint64, name string) []byte { return nt.Entry(file, nt.Name(parent, name, nt.Win32)) }
	record := func(n int, flags uint16, attributes ...[]byte) {
		at := (table + n) * cluster
		if n >= 16 {
			at = (table2 + n - 16) * cluster
		}
		copy(v[at:], nt.Record(n, flags, append([][]byte{nt.Standard(nt.Filetime)}, attributes...)...))
	}
	folder := func(n int, parent uint64, title string, entries ...[]byte) {
		record(n, 3, name(parent, title, nt.Win32), nt.Folder(entries...))
	}
	file := func(n int, parent uint64, title string, content []byte) {
		record(n, 1, name(parent, title, nt.Win32), content)
	}
	record(0, 1, nt.Resident(nt.AttributeList, "", nt.ListEntry(nt.Data, 16, 1, 1)), name(5, "$MFT", nt.Win32AndDOS),
		nt.NonResident(nt.Data, "", 0, 24*nt.RecordSize, 0, nt.Runs(16, table)))
	record(1, 1, nt.NonResident(nt.Data, "", 16, 0, 0, nt.Runs(8, table2)))
	folder(5, 5, ".", entry(0, 5, "$MFT"), entry(8, 5, "$Recycle.Bin"), entry(5, 5, "."), entry(7, 5, "Users"), entry(6, 5, "WINDOWS"))
	folder(6, 5, "WINDOWS", entry(9, 6, "Prefetch"))
	folder(7, 5, "Users", entry(14, 7, "Zoë"), entry(15, 7, `..\..\a`))
	folder(8, 5, "$Recycle.Bin", entry(18, 8, "S-1-5-21"))
	record(9, 3, name(6, "Prefetch", nt.Win32), nt.NonResident(nt.IndexAllocation, "$I30", 0, 4096, 0, nt.Runs(4, index)), nt.Folder())
	copy(v[index*cluster:], nt.FolderNode(entry(10, 9, "A.EXE-1.pf"), nt.Entry(10, nt.Name(9, "AEXE~1.PF", nt.DOS)), entry(11, 9, "B.EXE-2.pf"),
		entry(12, 9, "C.EXE-3.pf"), entry(13, 9, "Layout.ini")))
	file(10, 9, "A.EXE-1.pf", nt.Resident(nt.Data, "", []byte("in the record")))
	// two clusters apart from each other, with a hole behind them
	sparse := nt.NonResident(nt.Data, "", 0, 3*cluster+100, 0, nt.Runs(1, data+1, 1, data, 2, -1))
	sparse[13] = 0x80
	file(11, 9, "B.EXE-2.pf", sparse)
	copy(v[data*cluster:], bytes.Repeat([]byte("2"), cluster))
	copy(v[(data+1)*cluster:], bytes.Repeat([]byte("1"), cluster))
	// 16 clusters compressed to one: four times an x and 4095 more of it
	file(12, 9, "C.EXE-3.pf", nt.NonResident(nt.Data, "", 0, 16*cluster, 4, nt.Runs(1, data+2, 15, -1)))
	copy(v[(data+2)*cluster:], bytes.Repeat([]byte{0x03, 0xB0, 0x02, 'x', 0xFC, 0x0F}, 4))
	file(13, 9, "Layout.ini", nt.Resident(nt.Data, "", []byte("not collected")))
	folder(14, 7, "Zoë", entry(16, 14, "NTUSER.DAT"))
	folder(15, 7, `..\..\a`, entry(17, 15, "NTUSER.DAT"))
	file(16, 14, "NTUSER.DAT", nt.Resident(nt.Data, "", []byte("a hive")))
	file(17, 15, "NTUSER.DAT", nt.Resident(nt.Data, "", []byte("another")))
	folder(18, 8, "S-1-5-21", entry(19, 18, "$IABCDEF.txt"))
	file(19, 18, "$IABCDEF.txt", nt.Resident(nt.Data, "", []byte("deleted")))
	return v
}

var when = time.Date(2024, 3, 1, 12, 0, 0, 0, time.UTC) // of every file, nt.Filetime

// files is a sink in memory, on a disk that is soon full.
type files struct {
	of    map[string]*file
	notes map[string]error
}

type file struct {
	content            []byte
	accessed, modified time.Time
}

func (f *file) Write(b []byte) (int, error) {
	if len(f.content)+len(b) > 1<<20 {
		return 0, errors.New("disk full")
	}
	f.content = append(f.content, b...)
	return len(b), nil
}

func (f *file) Close() error { return nil }

func (f files) create(volPath string) (io.WriteCloser, error) {
	f.of[volPath] = &file{}
	return f.of[volPath], nil
}

func (f files) setTimes(volPath string, accessed, modified time.Time) {
	f.of[volPath].accessed, f.of[volPath].modified = accessed, modified
}

func (f files) remove(volPath string) { delete(f.of, volPath) }

func (f files) note(volPath string, err error) { f.notes[volPath] = errors.Join(f.notes[volPath], err) }

// collect collects all sets of a volume.
func collect(v []byte) (files, error) {
	f := files{map[string]*file{}, map[string]error{}}
	return f, extract(bytes.NewReader(v), []string{"windows-core"}, f)
}

func TestExtract(t *testing.T) {
	v := volume()
	got, err := collect(v)
	if err != nil || len(got.notes) > 0 {
		t.Fatalf("%v, notes %v", err, got.notes)
	}
	table := append(bytes.Clone(v[4*cluster:20*cluster]), v[32*cluster:40*cluster]...)
	want := map[string]string{
		"$MFT":                               string(table),
		"Windows/Prefetch/A.EXE-1.pf":        "in the record",
		"Windows/Prefetch/B.EXE-2.pf":        strings.Repeat("1", cluster) + strings.Repeat("2", cluster) + strings.Repeat("\x00", cluster+100),
		"Windows/Prefetch/C.EXE-3.pf":        strings.Repeat("x", 16*cluster),
		"Users/Zoë/NTUSER.DAT":               "a hive",
		"Users/.._.._a#15/NTUSER.DAT":        "another", // and not two folders further up
		"$Recycle.Bin/S-1-5-21/$IABCDEF.txt": "deleted",
	}
	for name, content := range want {
		if got.of[name] == nil || string(got.of[name].content) != content {
			t.Errorf("%s: %v, want %q", name, got.of[name], content)
		} else if f := got.of[name]; !f.accessed.Equal(when) || !f.modified.Equal(when) {
			t.Errorf("%s: accessed %v and modified %v, want %v", name, f.accessed, f.modified, when)
		}
	}
	for name := range got.of {
		if _, ok := want[name]; !ok {
			t.Errorf("%s was not to be collected", name)
		}
	}
}

// What cannot be read is told of: a file that is damaged in part is there, with zeros
// for that part, and one that breaks off is not.
func TestExtractDamaged(t *testing.T) {
	v := volume()
	const packed, sparse = "Windows/Prefetch/C.EXE-3.pf", "Windows/Prefetch/B.EXE-2.pf"
	copy(v[54*cluster+6:], []byte{0x03, 0xB0, 0x02, 'x', 0xFF, 0xFF}) // the second block of 4 KB
	got, err := collect(v)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("x", 4096)
	if f := got.of[packed]; f == nil || len(f.content) != 16*cluster || !strings.HasPrefix(string(f.content), want) || got.notes[packed] == nil {
		t.Errorf("a damaged block: %d files, notes %v", len(got.of), got.notes)
	}
	got, err = collect(v[:52*cluster]) // the image ends in front of the content of B
	if err != nil {
		t.Fatal(err)
	}
	if got.of[sparse] != nil || got.notes[sparse] == nil || got.of["$MFT"] == nil {
		t.Errorf("content behind the end: %v, notes %v", got.of[sparse], got.notes)
	}
}

func TestTree(t *testing.T) {
	dir := t.TempDir()
	to := &tree{dir: dir}
	if err := extract(bytes.NewReader(volume()), []string{"recyclebin"}, to); err != nil || to.notes != 0 {
		t.Fatalf("%v, %d notes", err, to.notes)
	}
	name := filepath.Join(dir, "$Recycle.Bin", "S-1-5-21", "$IABCDEF.txt")
	if st, err := os.Stat(name); err != nil || !st.ModTime().Equal(when) {
		t.Errorf("modified %v (%v), want %v", st.ModTime(), err, when)
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != "deleted" {
		t.Errorf("%q (%v)", b, err)
	}
	// once more: no file is written over that another name led to
	if err := extract(bytes.NewReader(volume()), []string{"recyclebin"}, to); err != nil || to.notes != 1 {
		t.Errorf("%v, %d notes", err, to.notes)
	}
	if b, err := os.ReadFile(name); err != nil || string(b) != "deleted" {
		t.Errorf("after the second time %q (%v)", b, err)
	}
	to.remove("$Recycle.Bin/S-1-5-21/$IABCDEF.txt")
	if _, err := os.Stat(name); err == nil {
		t.Error("the file is still there")
	}
	if w, err := to.create("../a"); err == nil {
		w.Close()
		t.Error("a file was made outside of the tree")
	}
}

// FuzzExtract: whatever is on a volume, the collection ends, no library breaks on it,
// and every file is in the tree that it is collected to.
func FuzzExtract(f *testing.F) {
	base := volume()
	parts := [][2]int{{0, 72}}
	for _, at := range []int{4, 5, 9, 10, 11, 12, 13, 14, 15, 16, 18, 19, 32, 33, 34, 35} {
		at *= cluster
		parts = append(parts, [2]int{at, at + int(binary.LittleEndian.Uint16(base[at+24:]))})
	}
	parts = append(parts, [2]int{48 * cluster, 48*cluster + 640}, [2]int{54 * cluster, 54*cluster + 26})
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		got, err := collect(fuzzfile.Patch(base, changes, parts...))
		if err != nil && len(got.of) > 0 {
			t.Errorf("%d files with the error %v", len(got.of), err)
		}
		for name, err := range got.notes {
			if broken := (*contain.Broken)(nil); errors.As(err, &broken) {
				t.Errorf("%s: %v", name, err)
			}
		}
		for name := range got.of {
			if !filepath.IsLocal(filepath.FromSlash(name)) || path.Clean(name) != name || strings.ContainsAny(name, `\:`+"\x00") {
				t.Errorf("a file at %q", name)
			}
		}
	})
}
