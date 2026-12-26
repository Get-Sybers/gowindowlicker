package amcache

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
)

const bins = 0x1000 // where the cells of a hive begin

// FuzzParseEntries: an Amcache hive damaged in any way gives as many records as
// it says, each with a time that is one or none.
func FuzzParseEntries(f *testing.F) {
	base, err := os.ReadFile(filepath.Join("testdata", "Amcache.hve"))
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
		n, found, err := parseEntries(h, &emitter{enc: json.NewEncoder(&out)})
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Count(out.Bytes(), []byte("\n"))
		if lines != n || !found && n != 0 {
			t.Errorf("%d records, %d lines, Amcache is %v", n, lines, found)
		}
		for dec := json.NewDecoder(&out); dec.More(); {
			var r record
			if err := dec.Decode(&r); err != nil {
				t.Fatal(err)
			}
			if _, err := time.Parse(time.RFC3339, r.FileKeyLastWriteTimestamp); r.FileKeyLastWriteTimestamp != "" && err != nil {
				t.Error(err)
			}
			fuzzfile.CheckJSON(t, &r)
		}
	})
}
