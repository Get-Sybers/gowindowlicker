package prefetch

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

const filetime = 133537680000000000 // 2024-03-01T12:00:00Z

var accessed = []string{`\VOLUME{01d1}\WINDOWS\NTDLL.DLL`, `\VOLUME{01d1}\USERS\ZOË\ДОКУМЕНТЫ\A.EXE`}

// scca builds a prefetch file as it is before compression: a header, the file
// information, the table of the files that were read, and their names.
func scca(version uint32) []byte {
	b := make([]byte, 84+224)
	put := func(off int, v any) { _, _ = binary.Encode(b[off:], binary.LittleEndian, v) }
	text := func(s string) (t []byte) {
		for _, u := range utf16.Encode([]rune(s)) {
			t = binary.LittleEndian.AppendUint16(t, u)
		}
		return t
	}
	copy(b[4:], "SCCA")
	copy(b[16:], text("A.EXE"))
	put(0, version)
	put(76, uint32(0x5C7A6B9D))
	entry, name := 32, 12 // the size of an entry in the table, and where its name is in it
	switch version {
	case 17:
		entry, name = 20, 8
		put(84+36, uint64(filetime))
		put(84+60, uint32(3))
	case 23:
		put(84+44, uint64(filetime))
		put(84+68, uint32(3))
	default:
		put(84+44, []uint64{filetime, filetime - 1e10})
		put(84+124, uint32(3))
	}
	put(84, []uint32{uint32(len(b)), uint32(len(accessed))})
	table := make([]byte, entry*len(accessed))
	var names []byte
	for i, s := range accessed {
		_, _ = binary.Encode(table[i*entry+name:], binary.LittleEndian, []uint32{uint32(len(names)), uint32(len(text(s)) / 2)})
		names = append(names, text(s+"\x00")...)
	}
	put(84+16, []uint32{uint32(len(b) + len(table)), uint32(len(names))})
	path := text(`\DEVICE\A.EXE`)
	put(84+128, []uint32{uint32(len(b) + len(table) + len(names)), uint32(len(path) + 4)})
	b = slices.Concat(b, table, names, path)
	put(12, uint32(len(b)))
	return b
}

// compress is LZXPRESS Huffman with one fixed code: 8 bits for a match up to 255
// bytes back, 9 for a byte of its own.
func compress(data []byte) []byte {
	var out []byte
	for start := 0; start < len(data); start += 1 << 16 {
		chunk := data[start:min(start+1<<16, len(data))]
		table := bytes.Repeat([]byte{0x99}, 128)
		table = append(table, bytes.Repeat([]byte{0x88}, 64)...)
		out = append(out, append(table, make([]byte, 64)...)...)

		// the decoder reads two words ahead, so the bits go to a word that it has
		// reached already, and whole bytes behind that
		words := []int{len(out), len(out) + 2}
		out = append(out, 0, 0, 0, 0)
		used, loaded := 0, 32
		put := func(v uint32, n int) {
			for i := n - 1; i >= 0; i-- {
				if v>>i&1 == 1 {
					out[words[used/16]+1-used%16/8] |= 0x80 >> (used % 8)
				}
				used++
			}
			if loaded -= n; loaded < 16 {
				words = append(words, len(out))
				out = append(out, 0, 0)
				loaded += 16
			}
		}
		for i := 0; i < len(chunk); {
			best, length := 0, 0
			for back := 1; back <= min(255, i); back++ {
				n := 0
				for i+n < len(chunk) && chunk[i+n] == chunk[i+n-back] {
					n++
				}
				if n > length {
					best, length = back, n
				}
			}
			if length < 3 {
				put(256+uint32(chunk[i]), 9)
				i++
				continue
			}
			i += length
			length -= 3
			bits := 0
			for best>>(bits+1) > 0 {
				bits++
			}
			put(uint32(bits)<<4|uint32(min(length, 15)), 8)
			switch {
			case length >= 15+255:
				out = append(out, 255, byte(length), byte(length>>8))
			case length >= 15:
				out = append(out, byte(length-15))
			}
			put(uint32(best)&(1<<bits-1), bits)
		}
	}
	return out
}

func mam(data []byte) []byte {
	return append(binary.LittleEndian.AppendUint32([]byte("MAM\x04"), uint32(len(data))), compress(data)...)
}

func TestParseBytesVersions(t *testing.T) {
	for version, name := range map[uint32]string{17: "WinXP", 23: "Vista", 26: "Win8.1", 30: "Win10", 31: "Win11"} {
		for _, b := range [][]byte{scca(version), mam(scca(version))} {
			r, err := parseBytes(b, "a.pf", time.Time{})
			if err != nil {
				t.Errorf("%s: %v", name, err)
				continue
			}
			if r.Version != name || r.Executable != "A.EXE" || r.RunCount != 3 || r.LastRun != "2024-03-01T12:00:00Z" ||
				r.Hash != "0x5C7A6B9D" || !slices.Equal(r.FilesAccessed, accessed) {
				t.Errorf("%s: %+v", name, r)
			}
		}
	}
}

// What a damaged file still holds is in the record; what it does not is left out.
func TestParseBytesDamaged(t *testing.T) {
	names := func(b []byte) []string {
		t.Helper()
		r, err := parseBytes(b, "a.pf", time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if r.Executable != "A.EXE" || r.RunCount != 3 || r.LastRun != "2024-03-01T12:00:00Z" {
			t.Errorf("%+v", r)
		}
		return r.FilesAccessed
	}
	const info, table = 84, 84 + 224
	whole := scca(30)
	for what, tc := range map[string]struct {
		b    []byte
		want []string
	}{
		"four billion entries": {fuzzfile.Patch(whole, fuzzfile.Change(info+4, 0xFF, 0xFF, 0xFF, 0xFF)), accessed},
		"a name of 4 MB":       {fuzzfile.Patch(whole, fuzzfile.Change(table+16, 0, 0, 0x20, 0)), accessed[1:]},
		"cut off in the names": {whole[:len(whole)-60], accessed[:1]},
		"compressed, cut off":  {mam(whole)[:400], accessed[:1]},
	} {
		if got := names(tc.b); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", what, got, tc.want)
		}
	}
	// the file ends right behind the number of the names, which is four billion
	end := append(fuzzfile.Change(info+4, 0xFF, 0xFF, 0xFF, 0xFF), fuzzfile.Change(info+8)...)
	if r, err := parseBytes(fuzzfile.Patch(whole, end), "a.pf", time.Time{}); err != nil || len(r.FilesAccessed) > 0 {
		t.Errorf("a file without names gave %+v (%v)", r, err)
	}
	// a run that never was
	r, err := parseBytes(fuzzfile.Patch(scca(17), fuzzfile.Change(info+36, 0, 0, 0, 0, 0, 0, 0, 0)), "a.pf", time.Time{})
	if err != nil || r.LastRun != "" {
		t.Errorf("last run %q (%v), want none", r.LastRun, err)
	}
	// 4 GB out of nothing
	if r, err := parseBytes([]byte("MAM\x04\xff\xff\xff\xff"), "a.pf", time.Time{}); err == nil {
		t.Errorf("a file of 8 bytes gave %+v", r)
	}
}

// parse parses a prefetch file and holds the record to what it promises: times that can
// be read, and only names that are in the file, whose size decompressed is given.
func parse(t *testing.T, b []byte, size int) {
	t.Helper()
	r, err := parseBytes(b, "a.pf", time.Time{})
	if err != nil {
		if r != nil {
			t.Errorf("a record together with the error %v", err)
		}
		return
	}
	for _, run := range append(r.PreviousRuns, r.LastRun) {
		if _, err := time.Parse(time.RFC3339, run); run != "" && err != nil {
			t.Error(err)
		}
	}
	if n := len(strings.Join(r.FilesAccessed, "")); n > 8*size {
		t.Errorf("%d bytes of names out of a file of %d", n, size)
	}
	fuzzfile.CheckJSON(t, r)
}

// FuzzParseBytes: a prefetch file damaged in any way gives a record or an error.
func FuzzParseBytes(f *testing.F) {
	for _, version := range []uint8{17, 23, 26, 30, 31} {
		f.Add(version, []byte(nil))
	}
	f.Fuzz(func(t *testing.T, version uint8, changes []byte) {
		b := fuzzfile.Patch(scca(uint32(version)), changes)
		parse(t, b, len(b))
	})
}

// FuzzParsePacked: so does one that is damaged as Windows 10 and 11 have it, compressed.
func FuzzParsePacked(f *testing.F) {
	plain := scca(30)
	packed := mam(plain)
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		parse(t, fuzzfile.Patch(packed, changes), 1<<16) // what one block can hold
	})
}
