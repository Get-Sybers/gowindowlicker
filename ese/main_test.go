package ese

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/Velocidex/ordereddict"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	"github.com/Get-Sybers/gowindowlicker/origin"
)

const pageSize = 4096

func words(v ...any) (b []byte) {
	for _, v := range v {
		if s, ok := v.(string); ok {
			b = append(b, s...)
			continue
		}
		b, _ = binary.Append(b, binary.LittleEndian, v)
	}
	return b
}

func utf16le(s string) (b []byte) {
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// page builds a leaf page; the first value of a page is its own.
func page(rows ...[]byte) []byte {
	b := make([]byte, pageSize)
	at := 40
	for i, row := range slices.Insert(rows, 0, make([]byte, 16)) {
		copy(b[at:], row)
		tag := pageSize - 4*(i+1)
		copy(b[tag:], words(uint16(len(row)), uint16(at-40)))
		at += len(row)
	}
	copy(b[34:], words(uint16(len(rows)+1), uint32(2)))
	return b
}

// column is a column in the catalog of a test database.
type column struct {
	id    uint32
	name  string
	kind  uint32
	size  uint32
	flags uint32
}

// entry builds a row of the catalog: a table (kind 1) or a column (2).
func entry(kind uint16, id uint32, name string, body []byte) []byte {
	b := words(uint16(1), "k", uint8(8), uint8(128), uint16(4+10+len(body)))
	b = append(b, words(uint32(1), kind, id)...)
	b = append(b, body...)
	return append(b, words(uint16(len(name)), name)...)
}

// table is a table of a test database; rows are what row builds.
type table struct {
	name string
	cols []column
	rows [][]byte
}

// row builds a row: the fixed columns up to number fixed, one behind the other,
// then the variable ones, then the tagged ones.
func row(fixed uint8, data []byte, variable [][]byte, tagged ...any) []byte {
	b := words(uint16(1), "k")
	b = append(b, words(fixed, uint8(127+len(variable)), uint16(4+len(data)))...)
	b = append(b, data...)
	end := 0
	for _, v := range variable {
		end += len(v)
		if v == nil {
			b = append(b, words(uint16(end|0x8000))...)
		} else {
			b = append(b, words(uint16(end))...)
		}
	}
	b = append(b, bytes.Join(variable, nil)...)
	var list, values []byte
	for i := 0; i < len(tagged); i += 2 {
		list = append(list, words(uint16(tagged[i].(int)), uint16(2*len(tagged)+len(values)))...)
		values = append(values, tagged[i+1].([]byte)...)
	}
	return append(append(b, list...), values...)
}

// buildDatabase lays out a header, its shadow, the catalog at page 4 and a page
// for each table from 5 on.
func buildDatabase(tables ...table) []byte {
	head := make([]byte, pageSize)
	copy(head[4:], words(uint32(0x89abcdef), uint32(0x620)))
	copy(head[232:], words(uint32(20), uint32(pageSize)))
	var catalog [][]byte
	var pages []byte
	for i, t := range tables {
		catalog = append(catalog, entry(1, 0, t.name, words(uint32(5+i), uint32(0))))
		for _, c := range t.cols {
			catalog = append(catalog, entry(2, c.id, c.name, words(c.kind, c.size, c.flags, uint32(1200))))
		}
		pages = append(pages, page(t.rows...)...)
	}
	return slices.Concat(head, make([]byte, 4*pageSize), page(catalog...), pages)
}

const provider = "{973F5D5C-1D90-4944-BE8E-24B94231A174}"

// srum is a database like SRUDB.dat, with a column of every type.
func srum() []byte {
	sid := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0}
	idMap := table{name: "SruDbIdMapTable",
		cols: []column{{1, "IdType", 2, 1, 0}, {2, "IdIndex", 4, 4, 0}, {256, "IdBlob", 11, 0, 0}},
		rows: [][]byte{
			row(2, words(uint8(0), int32(7)), nil, 256, utf16le("Zoë.exe\x00")),
			row(2, words(uint8(3), int32(8)), nil, 256, sid),
		}}
	data := table{name: provider,
		cols: []column{
			{1, "AutoIncId", 4, 4, 0}, {2, "TimeStamp", 8, 8, 0}, {3, "AppId", 4, 4, 0}, {4, "UserId", 4, 4, 0},
			{5, "Bytes", 15, 8, 0}, {6, "Flag", 1, 1, 0}, {7, "Word", 17, 2, 0}, {8, "Single", 6, 4, 0}, {9, "Guid", 16, 16, 0},
			{10, "Installed", 8, 8, 1}, {11, "Raw", 9, 3, 0},
			{128, "Name", 10, 0, 0}, {129, "Blob", 9, 0, 0}, {130, "Empty", 10, 0, 0},
			{256, "Long", 12, 0, 0}, {257, "Count", 14, 4, 0}, {258, "Big", 15, 8, 0},
		},
		rows: [][]byte{row(11,
			words(int32(1), math.Float64bits(45352.5), int32(7), int32(8), uint64(4096), uint8(1), uint16(443), float32(1.5),
				[16]byte{1, 2, 3}, uint64(133537680000000000), [3]byte{1, 2, 3}),
			[][]byte{utf16le("Zoë"), {0xDE, 0xAD}, nil},
			// a compressed text ("abc" in 7 bits a letter), then a number that begins where it ends
			256, []byte{1, 8, 0x61, 0xF1, 0x18}, 257, words(uint32(5)), 258, words(uint64(1<<40)))}}
	return buildDatabase(idMap, data)
}

// dumpAll reads every row of every table, as JSON.
func dumpAll(t testing.TB, b []byte) (rows []string, db *database) {
	t.Helper()
	db, err := openDatabase(bytes.NewReader(b))
	if err != nil {
		return nil, nil
	}
	for _, name := range db.Tables.Keys() {
		err := db.dump(name, func(row *ordereddict.Dict) error {
			line, err := json.Marshal(row)
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			rows = append(rows, string(line))
			return nil
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	return rows, db
}

func TestDatabase(t *testing.T) {
	rows, db := dumpAll(t, srum())
	want := []string{
		`{"IdType":0,"IdIndex":7,"IdBlob":"` + hex.EncodeToString(utf16le("Zoë.exe\x00")) + `"}`,
		`{"IdType":3,"IdIndex":8,"IdBlob":"01020000000000052000000020020000"}`,
		`{"AutoIncId":1,"TimeStamp":"2024-03-01T12:00:00Z","AppId":7,"UserId":8,"Bytes":4096,"Flag":true,"Word":443,"Single":1.5,` +
			`"Guid":"{00030201-0000-0000-0000-000000000000}","Installed":"2024-03-01T12:00:00Z","Raw":"AQID",` +
			`"Name":"Zoë","Blob":"dead","Empty":null,"Long":"abc","Count":5,"Big":1099511627776}`,
	}
	if !slices.Equal(rows, want) {
		t.Errorf("rows:\n%s\nwant:\n%s", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if db.pages.damaged != 0 {
		t.Errorf("%d damaged pages in a sound database", db.pages.damaged)
	}
	ids := loadIdMap(db)
	if ids[7].name != "Zoë.exe" || ids[8].name != "S-1-5-32-544" {
		t.Errorf("id map: %+v", ids)
	}
}

// Two tables with one name between them, and one with the name of the index.
func TestProcessDbKeepsTablesApart(t *testing.T) {
	cols := []column{{1, "N", 4, 4, 0}}
	one := func(name string, n int32) table { return table{name, cols, [][]byte{row(1, words(n), nil)}} }
	path, out := filepath.Join(t.TempDir(), "SRUDB.dat"), t.TempDir()
	b := buildDatabase(one("a/b", 1), one(`a\b`, 2), one("goese", 3), one(provider, 4), one("NetworkDataUsage", 5), one(strings.Repeat("x", 300), 6))
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	failed, err := processDb(path, "", out, "", "", false, false, true, origin.Stamp{}, func(table, file string, rows int) {
		line, _ := os.ReadFile(filepath.Join(out, file))
		var r struct{ N int }
		if err := json.Unmarshal(line, &r); err != nil {
			t.Errorf("%s: %v", file, err)
		}
		files[file] = string(rune('0' + r.N))
	})
	if err != nil || failed != 0 {
		t.Fatalf("%d tables failed (%v)", failed, err)
	}
	want := map[string]string{"a_b.jsonl": "1", "a_b-2.jsonl": "2", "goese-2.jsonl": "3", "NetworkDataUsage.jsonl": "4",
		"NetworkDataUsage-2.jsonl": "5", strings.Repeat("x", 200) + ".jsonl": "6"}
	for file, n := range want {
		if files[file] != n {
			t.Errorf("%s holds the row %q, want %s", file, files[file], n)
		}
	}
	if len(files) != len(want) {
		t.Errorf("files %v", files)
	}
}

func TestDecodeSid(t *testing.T) {
	for in, want := range map[string]string{
		"010100000000000512000000":         "S-1-5-18",
		"01020000000000052000000020020000": "S-1-5-32-544",
		"0100ffffffffffff":                 "S-1-281474976710655",
		"0102000000000005200000002002":     "", // cut off
		"01":                               "",
	} {
		b, _ := hex.DecodeString(in)
		if got := decodeSid(b); got != want {
			t.Errorf("decodeSid(%s) = %q, want %q", in, got, want)
		}
	}
}

// Pages that go-ese would not survive: they are cut off, and that is said.
func TestDamagedPages(t *testing.T) {
	at := 7 * pageSize // the page of the second table
	for what, change := range map[string][]byte{
		"65535 values":              fuzzfile.Change(at+34, 0xFF, 0xFF),
		"a value beyond the page":   fuzzfile.Change(at+pageSize-6, 0xFF, 0x1F),
		"a value larger than it is": fuzzfile.Change(at+pageSize-8, 0xFF, 0x1F),
	} {
		rows, db := dumpAll(t, fuzzfile.Patch(srum(), change))
		if len(rows) != 2 || db.pages.damaged != 1 {
			t.Errorf("%s: %d rows, %d damaged pages, want the two of the first table and one page", what, len(rows), db.pages.damaged)
		}
	}
	if rows, db := dumpAll(t, srum()[:at+pageSize/2]); len(rows) != 2 || db.pages.damaged != 1 {
		t.Errorf("a database cut off in its last page: %d rows, %d damaged pages", len(rows), db.pages.damaged)
	}
	// in the format for large pages a value has two bytes of its own
	b := make([]byte, 1<<15)
	copy(b[34:], words(uint16(2)))
	copy(b[len(b)-4:], words(uint16(16), uint16(0), uint16(1), uint16(16))[:4])
	copy(b[len(b)-8:], words(uint16(1), uint16(16)))
	p := &pages{r: bytes.NewReader(b), size: 1 << 15, wide: true}
	if p.load(0); p.damaged != 1 || binary.LittleEndian.Uint16(p.buf[34:]) != 1 {
		t.Errorf("a value of one byte: %d damaged pages, %d values", p.damaged, binary.LittleEndian.Uint16(p.buf[34:]))
	}
}
