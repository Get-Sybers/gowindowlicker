package ese

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/go-ese/parser"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

// used lists the parts of a page that hold something: its header and values, and
// the list of them at its end.
func used(b []byte, at int) [][2]int {
	n := int(binary.LittleEndian.Uint16(b[at+34:]))
	last := binary.LittleEndian.Uint32(b[at+pageSize-4*n:])
	return [][2]int{{at, at + 40 + int(last>>16) + int(last&0xFFFF)}, {at + pageSize - 4*n, at + pageSize}}
}

// FuzzDatabase: a database damaged in any way gives rows, no more than its pages
// have room for, the same ones every time, and says so when pages are damaged.
func FuzzDatabase(f *testing.F) {
	base := srum()
	parts := [][2]int{{0, 240}}
	for at := 5 * pageSize; at < len(base); at += pageSize {
		parts = append(parts, used(base, at)...)
	}
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		data := fuzzfile.Patch(base, changes, parts...)
		rows, db := dumpAll(t, data)
		if db == nil {
			return
		}
		if n := len(data) / 4 * len(db.Tables.Keys()); len(rows) > n {
			t.Errorf("%d rows, there is room for %d", len(rows), n)
		}
		for _, r := range rows {
			if !json.Valid([]byte(r)) {
				t.Errorf("row %q", r)
			}
		}
		again, _ := dumpAll(t, data)
		if strings.Join(rows, "\n") != strings.Join(again, "\n") {
			t.Errorf("rows:\n%s\nthe second time:\n%s", strings.Join(rows, "\n"), strings.Join(again, "\n"))
		}
		loadIdMap(db)
	})
}

// FuzzRow: whatever the bytes of a row, every column in it is one of the table's,
// and what it holds is no larger than text and hex make it.
func FuzzRow(f *testing.F) {
	db, err := openDatabase(bytes.NewReader(srum()))
	if err != nil {
		f.Fatal(err)
	}
	cols := db.columns(provider)
	names := map[string]bool{}
	for _, c := range cols {
		names[c.Name] = true
	}
	l := newLayout(cols)
	if err := parser.WalkPages(db.ctx, 6, func(_ *parser.PageHeader, _ int64, v *parser.Value) error {
		f.Add(v.Buffer, false)
		f.Add(append([]byte{1, 0}, v.Buffer...), true)
		return nil
	}); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte, common bool) {
		before := bytes.Clone(b)
		row := l.row(b, common)
		if !bytes.Equal(b, before) {
			t.Error("decoding the row changed it")
		}
		size := 0
		for _, i := range row.Items() {
			if !names[i.Key] {
				t.Errorf("column %q is not in the table", i.Key)
			}
			if s, ok := i.Value.(string); ok {
				size += len(s)
			}
		}
		if size > 40+3*len(b) {
			t.Errorf("%d bytes of text out of a row of %d", size, len(b))
		}
		var back ordereddict.Dict
		if line, err := json.Marshal(row); err != nil || json.Unmarshal(line, &back) != nil {
			t.Errorf("%v is no JSON object (%v)", row, err)
		}
	})
}

// FuzzDecodeIdBlob: an id is the text or the SID that the blob holds, in full, or
// nothing.
func FuzzDecodeIdBlob(f *testing.F) {
	f.Add(int64(0), "5a006f00eb00")
	f.Add(int64(3), "010100000000000512000000")
	f.Add(int64(3), "01ff000000000005")
	f.Fuzz(func(t *testing.T, kind int64, blob string) {
		id := decodeIdBlob(kind, blob)
		if kind == 3 && id != "" {
			if n := strings.Count(id, "-") - 2; !strings.HasPrefix(id, "S-") || len(blob) < 2*(8+4*n) {
				t.Errorf("SID %q out of %q", id, blob)
			}
		}
		if len(id) > 3*len(blob) {
			t.Errorf("%q out of %q", id, blob)
		}
	})
}
