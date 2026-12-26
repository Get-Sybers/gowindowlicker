package re

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
)

const bins = 0x1000 // where the cells of a hive begin

// FuzzExtract: out of a hive damaged in any way come as many records as it says,
// each below the key its batch entry names, with a time that is one or none.
func FuzzExtract(f *testing.F) {
	base, err := os.ReadFile(filepath.Join("testdata", "SOFTWARE"))
	if err != nil {
		f.Fatal(err)
	}
	base = bytes.TrimRight(base, "\x00") // nothing but free space behind the cells
	b, err := loadBatch(filepath.Join("batch", "default.reb"))
	if err != nil {
		f.Fatal(err)
	}
	b.Keys = append(b.Keys,
		batchKey{Description: "all of it", KeyPath: "", Recursive: true},
		batchKey{Description: "one value", KeyPath: `Microsoft\Windows\CurrentVersion\Run`, ValueName: "onedrive"})
	paths := map[string]string{}
	for _, k := range b.Keys {
		paths[k.Description] = k.KeyPath
	}
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		data := slices.Concat(base[:bins], fuzzfile.Patch(base[bins:], changes))
		h, err := hive.Open(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		n, err := extract(h, b, "/x/SOFTWARE", &emitter{enc: json.NewEncoder(&out)})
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
			if !strings.HasPrefix(r.KeyPath, paths[r.Description]) {
				t.Errorf("%s: the key %q is not below %q", r.Description, r.KeyPath, paths[r.Description])
			}
			if _, err := time.Parse(time.DateTime, r.LastWriteTimestamp); r.LastWriteTimestamp != "" && err != nil {
				t.Error(err)
			}
			fuzzfile.CheckJSON(t, &r)
		}
	})
}
