package jle

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

// stream is one stream of a compound file.
type stream struct {
	name string
	data []byte
}

// compoundFile builds an OLE compound file with the streams under its root, all
// of them short enough for the mini stream, as in a real jump list.
func compoundFile(streams ...stream) []byte {
	const (
		sector, mini = 512, 64
		end, free    = 0xFFFFFFFE, 0xFFFFFFFF
	)
	pad := func(b []byte, to int) []byte { return append(b, make([]byte, (to-len(b)%to)%to)...) }
	chain := func(fat []uint32, n int) []uint32 { // n sectors behind the last one of fat
		for i := range n {
			next := uint32(len(fat) + 1)
			if i == n-1 {
				next = end
			}
			fat = append(fat, next)
		}
		return fat
	}
	words := func(v []uint32) []byte {
		b := make([]byte, 0, len(v)*4)
		for _, x := range v {
			b = binary.LittleEndian.AppendUint32(b, x)
		}
		for len(b)%sector != 0 {
			b = append(b, 0xFF)
		}
		return b
	}
	entry := func(name string, kind byte, child, start uint32, size int) []byte {
		e := make([]byte, 128)
		putUTF16(e, name)
		binary.LittleEndian.PutUint16(e[64:], uint16(2*len(name)+2))
		e[66], e[67] = kind, 1
		binary.LittleEndian.PutUint32(e[68:], free)
		binary.LittleEndian.PutUint32(e[72:], free)
		binary.LittleEndian.PutUint32(e[76:], child)
		binary.LittleEndian.PutUint32(e[116:], start)
		binary.LittleEndian.PutUint32(e[120:], uint32(size))
		return e
	}

	var ministream, dir []byte
	var minifat []uint32
	for i, s := range streams {
		e := entry(s.name, 2, free, uint32(len(minifat)), len(s.data))
		if i+1 < len(streams) { // the entries hang on each other as right siblings
			binary.LittleEndian.PutUint32(e[72:], uint32(i+2))
		}
		dir = append(dir, e...)
		body := pad(s.data, mini)
		minifat = chain(minifat, len(body)/mini)
		ministream = append(ministream, body...)
	}
	size := len(ministream)
	ministream = pad(ministream, sector)

	// sector 0 the FAT, then directory, mini FAT and mini stream
	fat := []uint32{0xFFFFFFFD}
	dirAt := len(fat)
	fat = chain(fat, (len(dir)+128+sector-1)/sector)
	miniAt := len(fat)
	fat = chain(fat, len(words(minifat))/sector)
	streamAt := len(fat)
	fat = chain(fat, len(ministream)/sector)
	dir = pad(append(entry("Root Entry", 5, 1, uint32(streamAt), size), dir...), sector)

	h := make([]byte, sector)
	copy(h, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1")
	binary.LittleEndian.PutUint16(h[24:], 0x3E)
	binary.LittleEndian.PutUint16(h[26:], 3)
	binary.LittleEndian.PutUint16(h[28:], 0xFFFE)
	binary.LittleEndian.PutUint16(h[30:], 9)
	binary.LittleEndian.PutUint16(h[32:], 6)
	binary.LittleEndian.PutUint32(h[44:], 1) // FAT sectors
	binary.LittleEndian.PutUint32(h[48:], uint32(dirAt))
	binary.LittleEndian.PutUint32(h[56:], 4096)
	binary.LittleEndian.PutUint32(h[60:], uint32(miniAt))
	binary.LittleEndian.PutUint32(h[64:], uint32(len(words(minifat))/sector))
	binary.LittleEndian.PutUint32(h[68:], end)
	for i := 80; i < sector; i++ {
		h[i] = 0xFF // no more FAT sectors
	}
	binary.LittleEndian.PutUint32(h[76:], 0)
	return bytes.Join([][]byte{h, words(fat), dir, words(minifat), ministream}, nil)
}

// lnkCreated builds the smallest shell link: a header with a creation time.
func lnkCreated(t time.Time) []byte {
	b := make([]byte, 80)
	copy(b, "\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46")
	binary.LittleEndian.PutUint64(b[28:], filetimeOf(t))
	return b
}

// destList builds a DestList stream of n entries.
func destList(version uint32, n int, when time.Time) []byte {
	list := make([]byte, 32)
	binary.LittleEndian.PutUint32(list, version)
	binary.LittleEndian.PutUint32(list[4:], uint32(n))
	for i := 1; i <= n; i++ {
		e := makeV3Entry(uint32(i), "DESKTOP-TEST", []byte{0, 0xC, 0x29, 1, 2, 3}, when, -1, 7, fmt.Sprintf(`C:\Users\jo\%d.zip`, i))
		switch {
		case version == 1:
			e = append(e[:112:112], e[128:]...)
		case i%2 == 0:
			e = append(append(e, 5, 0, 0, 0), "store"...) // a property store behind the path
		default:
			e = append(e, 0, 0, 0, 0)
		}
		list = append(list, e...)
	}
	return list
}

// jumpList builds an AutomaticDestinations file of n entries in one of the
// DestList versions, entry i created i seconds after when.
func jumpList(version uint32, n int, when time.Time) []byte {
	var streams []stream
	for i := 1; i <= n; i++ {
		streams = append(streams, stream{fmt.Sprintf("%x", i), lnkCreated(when.Add(time.Duration(i) * time.Second))})
	}
	return compoundFile(append(streams, stream{"DestList", destList(version, n, when)})...)
}

func TestParseBytesVersions(t *testing.T) {
	when := time.Date(2025, 3, 19, 7, 20, 55, 0, time.UTC)
	for _, version := range []uint32{1, 3, 4} {
		rec, err := parseBytes(jumpList(version, 20, when), "1b4dd67f29cb1962.automaticDestinations-ms")
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if len(rec.DestListEntries) != 20 {
			t.Fatalf("version %d: %d entries, want 20", version, len(rec.DestListEntries))
		}
		for i, e := range rec.DestListEntries {
			if want := fmt.Sprintf(`C:\Users\jo\%d.zip`, i+1); e.Path != want {
				t.Errorf("version %d: Path = %q, want %q", version, e.Path, want)
			}
			if want := dotnetDate(when.Add(time.Duration(i+1) * time.Second)); e.CreatedOn != want {
				t.Errorf("version %d: entry %d CreatedOn = %q, want %q", version, i+1, e.CreatedOn, want)
			}
		}
	}
}

// FuzzParseBytes: a jump list damaged in any way is a record or an error, never
// both, and never has more entries than its bytes can hold.
func FuzzParseBytes(f *testing.F) {
	when := time.Date(2025, 3, 19, 7, 20, 55, 0, time.UTC)
	lists := [][]byte{jumpList(1, 3, when), jumpList(3, 3, when), jumpList(4, 3, when)}
	for i := range lists {
		f.Add(uint8(i), []byte(nil))
	}
	const first = 2*512 + 128                                           // the directory entry of the first stream, behind header, FAT and root
	f.Add(uint8(0), fuzzfile.Change(first+120, 0xFF, 0xFF, 0xFF, 0xFF)) // 4 GiB, says its size
	f.Fuzz(func(t *testing.T, list uint8, changes []byte) {
		data := fuzzfile.Patch(lists[int(list)%len(lists)], changes)
		rec, err := parseBytes(data, "1b4dd67f29cb1962.automaticDestinations-ms")
		if (rec == nil) == (err == nil) {
			t.Fatalf("record %+v with error %v", rec, err)
		}
		if err != nil {
			return
		}
		if n := len(rec.DestListEntries); n*114 > len(data) {
			t.Errorf("%d entries out of %d bytes", n, len(data))
		}
		fuzzfile.CheckJSON(t, rec)
	})
}

// FuzzParseDestList is the same for the DestList stream alone, which the
// compound file around it lets a fuzzer reach but seldom.
func FuzzParseDestList(f *testing.F) {
	when := time.Date(2025, 3, 19, 7, 20, 55, 0, time.UTC)
	for _, version := range []uint32{1, 3, 4} {
		f.Add(destList(version, 2, when))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseDestList(data)
		if len(entries)*114 > len(data) {
			t.Errorf("%d entries out of %d bytes", len(entries), len(data))
		}
		if err == nil && uint32(len(entries)) < binary.LittleEndian.Uint32(data[4:]) {
			t.Errorf("%d entries of %d declared, and no error", len(entries), binary.LittleEndian.Uint32(data[4:]))
		}
		fuzzfile.CheckJSON(t, &record{DestListEntries: entries})
	})
}
