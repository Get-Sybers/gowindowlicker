package appcompat

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
)

const bins = 0x1000 // where the cells of a hive begin

// checkRecords holds the records of one cache to what they promise.
func checkRecords(t *testing.T, recs []*record, size int) {
	t.Helper()
	paths := 0
	for i, r := range recs {
		if r.CacheEntryPosition != i {
			t.Errorf("record %d is at position %d", i, r.CacheEntryPosition)
		}
		if _, err := time.Parse(time.RFC3339Nano, r.LastModifiedTimeUTC); r.LastModifiedTimeUTC != "" && err != nil {
			t.Error(err)
		}
		paths += len(r.Path)
		fuzzfile.CheckJSON(t, r)
	}
	if paths > 2*size { // no more than UTF-8 makes of UTF-16
		t.Errorf("%d bytes of paths out of a cache of %d", paths, size)
	}
}

// FuzzParseCache: a SYSTEM hive damaged in any way gives the entries of its
// cache, or says why it cannot.
func FuzzParseCache(f *testing.F) {
	base, err := os.ReadFile(filepath.Join("testdata", "SYSTEM"))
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
		recs, err := parseCache(h, "SYSTEM")
		if err != nil && recs != nil {
			t.Errorf("%d records with error %v", len(recs), err)
		}
		if found := appCompatCacheData(h, currentControlSet(h)) != nil; found == errors.Is(err, errNoAppCompatCache) {
			t.Errorf("the scan finds a cache: %v, the parser says %v", found, err)
		}
		checkRecords(t, recs, len(data))
	})
}

// cacheEntry builds one entry of a Windows 10 cache.
func cacheEntry(path string, modified uint64) []byte {
	var body []byte
	u := utf16.Encode([]rune(path))
	body = binary.LittleEndian.AppendUint16(body, uint16(2*len(u)))
	for _, c := range u {
		body = binary.LittleEndian.AppendUint16(body, c)
	}
	body = binary.LittleEndian.AppendUint64(body, modified)
	body = binary.LittleEndian.AppendUint32(body, 0) // no data
	e := append([]byte("10ts"), 0, 0, 0, 0)
	e = binary.LittleEndian.AppendUint32(e, uint32(len(body)))
	return append(e, body...)
}

// cache builds the data of a Windows 10 cache value.
func cache(entries ...[]byte) []byte {
	b := make([]byte, 0x34)
	b[0] = 0x34
	return append(b, bytes.Join(entries, nil)...)
}

func TestCacheRecords(t *testing.T) {
	const modified = 133537680000000000 // 2024-03-01T12:00:00Z
	recs := cacheRecords(cache(
		cacheEntry(`C:\Windows\System32\cmd.exe`, modified),
		cacheEntry(`C:\Users\Zoë\Документы\a.exe`, 0),
	), 1, "SYSTEM")
	want := []record{
		{ControlSet: 1, CacheEntryPosition: 0, Path: `C:\Windows\System32\cmd.exe`, LastModifiedTimeUTC: "2024-03-01T12:00:00Z", SourceFile: "SYSTEM"},
		// an entry without a timestamp has none, and not the year 1970
		{ControlSet: 1, CacheEntryPosition: 1, Path: `C:\Users\Zoë\Документы\a.exe`, SourceFile: "SYSTEM"},
	}
	if len(recs) != len(want) {
		t.Fatalf("%d records, want %d", len(recs), len(want))
	}
	for i := range want {
		if *recs[i] != want[i] {
			t.Errorf("record %d = %+v, want %+v", i, *recs[i], want[i])
		}
	}
}

// greedy is a cache of many entries without a path that each claim one of 64 KB.
func greedy(n int) []byte {
	e := append([]byte("10ts"), 0, 0, 0, 0, 2, 0, 0, 0, 0xFE, 0xFF)
	return cache(bytes.Repeat(e, n))
}

// FuzzCacheRecords: whatever the data of the cache value, its entries are no more
// than fit into it.
func FuzzCacheRecords(f *testing.F) {
	f.Add(cache(cacheEntry(`C:\a.exe`, 133537680000000000), cacheEntry(`C:\b.exe`, 0)))
	f.Add(greedy(3))
	f.Fuzz(func(t *testing.T, data []byte) {
		recs := cacheRecords(data, 1, "SYSTEM")
		if 14*len(recs) > len(data) {
			t.Errorf("%d records out of %d bytes", len(recs), len(data))
		}
		checkRecords(t, recs, len(data))
	})
}
