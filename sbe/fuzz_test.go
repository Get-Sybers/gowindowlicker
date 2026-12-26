package sbe

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
)

const bins = 0x1000 // where the cells of a hive begin

// FuzzWalkRoots: out of a hive damaged in any way come as many shellbags as it
// says, each at a slot below a BagMRU root, with a path that ends in its name and
// a time that is one or none.
func FuzzWalkRoots(f *testing.F) {
	base, err := os.ReadFile(filepath.Join("testdata", "NTUSER.DAT"))
	if err != nil {
		f.Fatal(err)
	}
	base = bytes.TrimRight(base, "\x00") // nothing but free space behind the cells
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		data := slices.Concat(base[:bins], fuzzfile.Patch(base[bins:], changes))
		h, err := hive.Open(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		n, err := walkRoots(h, "NTUSER.DAT", &emitter{enc: json.NewEncoder(&out)})
		if err != nil {
			t.Fatal(err)
		}
		if lines := bytes.Count(out.Bytes(), []byte("\n")); lines != n {
			t.Errorf("%d records, %d lines", n, lines)
		}
		for dec := json.NewDecoder(&out); dec.More(); {
			var r record
			if err := dec.Decode(&r); err != nil {
				t.Fatal(err)
			}
			if r.Slot < 0 || r.MRUPosition < -1 || !strings.HasPrefix(r.BagPath, bagRoots[0]) || !strings.HasSuffix(r.AbsolutePath, r.Value) {
				t.Errorf("%+v", r)
			}
			if _, err := time.Parse(time.DateTime, r.LastWriteTime); r.LastWriteTime != "" && err != nil {
				t.Error(err)
			}
			fuzzfile.CheckJSON(t, &r)
		}
	})
}

// FuzzDecodeShellItem: a shell item gives its type, and a name only when it is of
// a type that is decoded; the name is no longer than the item can hold.
func FuzzDecodeShellItem(f *testing.F) {
	f.Add([]byte("\x14\x00\x1f\x50\xe0\x4f\xd0\x20\xea\x3a\x69\x10\xa2\xd8\x08\x00\x2b\x30\x30\x9d\x00\x00"))
	f.Add([]byte("\x07\x00\x2fC:\\\x00"))
	// a directory with its long name in a BEEF0004 block of version 9
	f.Add([]byte("\x56\x00\x31\x00\x00\x00\x00\x00\x58\x5a\x65\x1c\x10\x00patcher\x00\x40\x00\x09\x00\x04\x00\xef\xbe" +
		"\x58\x5a\xbc\x1b\x58\x5a\xdc\x1c\x2e\x00\x00\x00\x67\x99\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00" +
		"\x00\x00\x00\x00\x00\x00\x00\x00\x0f\xf2\x9e\x00p\x00a\x00t\x00c\x00h\x00e\x00r\x00\x00\x00\x16\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, item []byte) {
		name, kind := decodeShellItem(item)
		if (kind == "") != (len(item) < 3) {
			t.Errorf("type %q of an item of %d bytes", kind, len(item))
		}
		if name == "" {
			return
		}
		if c := item[2]; c != 0x1F && c != 0x2F && c&0xF0 != 0x30 {
			t.Errorf("name %q for the type %s, which is not decoded", name, kind)
		}
		if len(name) > max(40, 2*len(item)) {
			t.Errorf("a name of %d bytes in an item of %d", len(name), len(item))
		}
	})
}

// fileEntry builds the shell item of a directory as one Windows version writes
// it: long is the offset of the long name in its extension block.
func fileEntry(short, name string, long int) []byte {
	block := make([]byte, long)
	binary.LittleEndian.PutUint16(block[2:], map[int]uint16{20: 3, 38: 7, 42: 8, 46: 9}[long])
	copy(block[4:], "\x04\x00\xef\xbe")
	binary.LittleEndian.PutUint16(block[16:], uint16(long))
	for _, u := range append(utf16.Encode([]rune(name)), 0, 0) { // the name's NUL, and the offset of the block
		block = binary.LittleEndian.AppendUint16(block, u)
	}
	binary.LittleEndian.PutUint16(block, uint16(len(block)))

	item := append(make([]byte, 14), short...)
	item = append(item, make([]byte, 2-len(short)%2)...)
	item[2] = 0x31
	item = append(item, block...)
	binary.LittleEndian.PutUint16(item, uint16(len(item)))
	return item
}

// FuzzLongName: the name a folder has comes back from its shell item whole, in
// every script and from every Windows version.
func FuzzLongName(f *testing.F) {
	f.Add("DOCUME~1", "Documents and Settings", uint8(0))
	f.Add("PROGRA~1", "Program Files", uint8(2))
	f.Add("4C52~1", "Документы", uint8(3))
	f.Add("5831~1", "報告 😀", uint8(1))
	f.Fuzz(func(t *testing.T, short, name string, version uint8) {
		if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) || len(name) > 1<<10 || len(short) > 12 {
			return // no such name
		}
		long := []int{20, 38, 42, 46}[version%4]
		if got, _ := decodeShellItem(fileEntry(short, name, long)); got != name {
			t.Errorf("the long name at %d: %q, want %q", long, got, name)
		}
	})
}
