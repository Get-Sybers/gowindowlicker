package hive

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"www.velocidex.com/golang/regparser"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

const filetime = 133537680000000000 // 2024-03-01T12:00:00Z

// writer builds the bins of a hive, cell by cell.
type writer struct{ b []byte }

func (w *writer) cell(data ...[]byte) uint32 {
	at := uint32(len(w.b))
	c := bytes.Join(append([][]byte{nil}, data...), nil)
	size := (4 + len(c) + 7) &^ 7
	w.b = binary.LittleEndian.AppendUint32(w.b, uint32(-size))
	w.b = append(w.b, c...)
	w.b = append(w.b, make([]byte, size-4-len(c))...)
	return at
}

func u16(v ...int) (b []byte) {
	for _, x := range v {
		b = binary.LittleEndian.AppendUint16(b, uint16(x))
	}
	return b
}

func u32(v ...uint32) (b []byte) {
	for _, x := range v {
		b = binary.LittleEndian.AppendUint32(b, x)
	}
	return b
}

func utf16le(s string) (b []byte) {
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// name returns the stored form of a name, and whether that is the compressed one.
func name(s string) ([]byte, bool) {
	var b []byte
	for _, r := range s {
		if r > 0xFF {
			return utf16le(s), false
		}
		b = append(b, byte(r))
	}
	return b, true
}

func (w *writer) value(n string, kind uint32, data []byte) uint32 {
	size, at := uint32(len(data)), uint32(0)
	switch {
	case len(data) <= 4:
		size |= 1 << 31
		at = le32(append(append([]byte(nil), data...), 0, 0, 0, 0))
	case len(data) > segment:
		var list []uint32
		for d := data; len(d) > 0; d = d[min(len(d), segment):] {
			list = append(list, w.cell(d[:min(len(d), segment)]))
		}
		at = w.cell([]byte("db"), u16(len(list)), u32(w.cell(u32(list...))))
	default:
		at = w.cell(data)
	}
	b, compressed := name(n)
	flags := 0
	if compressed {
		flags = 1
	}
	return w.cell([]byte("vk"), u16(len(b)), u32(size, at, kind), u16(flags, 0), b)
}

func (w *writer) key(n string, index uint32, values ...uint32) uint32 {
	list := noCell
	if len(values) > 0 {
		list = w.cell(u32(values...))
	}
	b, compressed := name(n)
	flags := 0
	if compressed {
		flags = 0x20
	}
	return w.cell([]byte("nk"), u16(flags), binary.LittleEndian.AppendUint64(nil, filetime),
		u32(0, 0, 0, 0, index, noCell, uint32(len(values)), list, noCell, noCell, 0, 0, 0, 0, 0), u16(len(b), 0), b)
}

func (w *writer) leaf(kind string, keys ...uint32) uint32 {
	b := append([]byte(kind), u16(len(keys))...)
	for _, k := range keys {
		b = append(b, u32(k)...)
		if kind == "lf" || kind == "lh" {
			b = append(b, 0, 0, 0, 0)
		}
	}
	return w.cell(b)
}

func (w *writer) hive(root uint32) []byte {
	h := make([]byte, binsAt)
	copy(h, "regf")
	copy(h[4:], u32(1, 1))
	copy(h[20:], u32(1, 5, 0, 1, root, uint32(len(w.b))))
	return append(h, w.b...)
}

// sample is a hive with every kind of index, name and value.
func sample() []byte {
	w := &writer{b: make([]byte, 32)}
	copy(w.b, "hbin")
	deep := w.key("deep", noCell, w.value("", regparser.REG_SZ, utf16le("default\x00")))
	run := w.key("Run", w.leaf("lh", deep),
		w.value("Документы", regparser.REG_EXPAND_SZ, utf16le("%TEMP%\\é.exe\x00")),
		w.value("Zoë", regparser.REG_MULTI_SZ, utf16le("one\x00two\x00\x00")),
		w.value("dword", regparser.REG_DWORD, u32(42)),
		w.value("big endian", regparser.REG_DWORD_BIG_ENDIAN, []byte{0, 0, 0, 7}),
		w.value("qword", regparser.REG_QWORD, []byte("db\x00\x00\x00\x00\x00\x00")),
		w.value("two bytes", regparser.REG_BINARY, []byte{1, 2}),
		w.value("long", regparser.REG_BINARY, bytes.Repeat([]byte("0123456789abcdef"), 1100)))
	a := w.leaf("lf", w.key("a", noCell), run)
	b := w.leaf("li", w.key("b", noCell), w.key("c", noCell))
	return w.hive(w.key("ROOT", w.leaf("ri", a, b)))
}

func open(t *testing.T, b []byte) *Hive {
	t.Helper()
	h, err := Open(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// dump writes the key and what is below it, one line for each key and value.
func dump(k *Key, path string, depth int, sb *strings.Builder) (keys, deepest int, data int64) {
	if k == nil {
		return 0, 0, 0
	}
	keys, deepest = 1, depth
	fmt.Fprintf(sb, "%s %s\n", path, k.LastWrite.UTC().Format(time.RFC3339))
	for _, v := range k.Values() {
		d := v.Data()
		data += int64(len(d.Data))
		fmt.Fprintf(sb, "%s %q %d %q %q %d %x %v\n", path, v.Name, d.Type, d.String, d.MultiSz, d.Uint64, d.Data[:min(len(d.Data), 8)], d.Error)
	}
	for _, sub := range k.Subkeys() {
		n, at, b := dump(sub, path+"\\"+sub.Name, depth+1, sb)
		keys, deepest, data = keys+n, max(deepest, at), data+b
	}
	return keys, deepest, data
}

func TestWalk(t *testing.T) {
	h := open(t, sample())
	var sb strings.Builder
	dump(h.Key(""), "ROOT", 0, &sb)
	want := `ROOT 2024-03-01T12:00:00Z
ROOT\a 2024-03-01T12:00:00Z
ROOT\Run 2024-03-01T12:00:00Z
ROOT\Run "Документы" 2 "%TEMP%\\é.exe\x00" [] 0 2500540045004d00 <nil>
ROOT\Run "Zoë" 7 "" ["one" "two"] 0 6f006e0065000000 <nil>
ROOT\Run "dword" 4 "" [] 42 2a000000 <nil>
ROOT\Run "big endian" 5 "" [] 7 00000007 <nil>
ROOT\Run "qword" 11 "" [] 25188 6462000000000000 <nil>
ROOT\Run "two bytes" 3 "" [] 0 0102 <nil>
ROOT\Run "long" 3 "" [] 0 3031323334353637 <nil>
ROOT\Run\deep 2024-03-01T12:00:00Z
ROOT\Run\deep "" 1 "default\x00" [] 0 6400650066006100 <nil>
ROOT\b 2024-03-01T12:00:00Z
ROOT\c 2024-03-01T12:00:00Z
`
	if sb.String() != want {
		t.Errorf("walk:\n%swant:\n%s", sb.String(), want)
	}
	if h.short {
		t.Error("the walk over a sound hive was cut short")
	}
	run := h.Key(`rUN`)
	if run == nil {
		t.Fatal("no key for rUN")
	}
	for _, v := range run.Values() {
		if v.Name == "long" {
			if d := v.Data(); !bytes.Equal(d.Data, bytes.Repeat([]byte("0123456789abcdef"), 1100)) {
				t.Errorf("a value in segments: %d bytes, %v", len(d.Data), d.Error)
			}
		}
	}
	if h.Key(`Run\deep`) == nil || h.Key(`Run\nope`) != nil || h.Key(`Run\deep\deep`) != nil {
		t.Error("Key does not find by path")
	}
}

func TestOpenRefusesWhatIsNoHive(t *testing.T) {
	for _, b := range []string{"", "reg", "regf", "not a hive", "regf" + strings.Repeat("\x00", 35)} {
		if h, err := Open(strings.NewReader(b), int64(len(b))); err == nil {
			t.Errorf("Open(%q) = %+v", b, h)
		}
	}
	// a header alone is a hive without keys
	b := "regf" + strings.Repeat("\x00", 508)
	if h, err := Open(strings.NewReader(b), int64(len(b))); err != nil || h.Key("") != nil {
		t.Errorf("a header alone: %+v, %v", h, err)
	}
}

// hostile are the hives that ended or stopped a run when regparser walked them.
func hostile() map[string][]byte {
	m := map[string][]byte{}
	build := func(what string, root func(w *writer) uint32) {
		w := &writer{b: make([]byte, 32)}
		m[what] = w.hive(root(w))
	}
	build("number at the end of the file", func(w *writer) uint32 {
		v := w.value("n", regparser.REG_QWORD, make([]byte, 8))
		copy(w.b[v+4+8:], u32(0xFFFF0)) // its data beyond the hive
		return w.key("ROOT", noCell, v)
	})
	build("index root in itself", func(w *writer) uint32 {
		at := uint32(len(w.b))
		return w.key("ROOT", w.leaf("ri", at, at, at, at))
	})
	build("key below itself", func(w *writer) uint32 {
		k := w.key("loop", noCell, w.value("v", regparser.REG_SZ, utf16le("x")))
		copy(w.b[k+4+28:], u32(w.leaf("lf", k, k, k, k)))
		return k
	})
	build("doubling", func(w *writer) uint32 {
		k := w.key("end", noCell)
		for range 60 {
			k = w.key("k", w.leaf("li", k, k))
		}
		return k
	})
	build("nested without end", func(w *writer) uint32 {
		k := w.key("end", noCell)
		for range 2000 {
			k = w.key("k", w.leaf("li", k))
		}
		return k
	})
	build("one long value a thousand times", func(w *writer) uint32 {
		data := w.cell(make([]byte, 16000))
		var values []uint32
		for range 1000 {
			v := w.value("v", regparser.REG_BINARY, make([]byte, 5))
			copy(w.b[v+4+4:], u32(16000, data))
			values = append(values, v)
		}
		return w.key("ROOT", noCell, values...)
	})
	return m
}

func TestHostile(t *testing.T) {
	for what, b := range hostile() {
		h := open(t, b)
		var sb strings.Builder
		keys, deepest, data := dump(h.Key(""), "", 0, &sb)
		if keys*80 > len(b) || deepest > maxDepth || data > 4*int64(len(b)) {
			t.Errorf("%s: %d keys, %d deep, %d bytes of data out of a hive of %d", what, keys, deepest, data, len(b))
		}
		cut := what == "nested without end" || what == "one long value a thousand times"
		if h.short != cut {
			t.Errorf("%s: cut short is %v", what, h.short)
		}
	}
}

// FuzzWalk: however a hive is damaged, a walk over all of it ends, meets no key
// twice, goes no deeper than Windows, reads no more data than a few times the
// hive, and finds the same again.
func FuzzWalk(f *testing.F) {
	hives := [][]byte{sample()}
	for _, b := range hostile() {
		if len(b) < 64<<10 {
			hives = append(hives, b)
		}
	}
	for i := range hives {
		f.Add(uint8(i), []byte(nil))
	}
	f.Fuzz(func(t *testing.T, i uint8, changes []byte) {
		whole := hives[int(i)%len(hives)]
		b := slices.Concat(whole[:binsAt], fuzzfile.Patch(whole[binsAt:], changes))
		h := open(t, b)
		var first, second strings.Builder
		keys, deepest, data := dump(h.Key(""), "", 0, &first)
		if keys*80 > len(b) || deepest > maxDepth || data > 4*int64(len(b)) {
			t.Errorf("%d keys, %d deep, %d bytes of data out of a hive of %d", keys, deepest, data, len(b))
		}
		dump(h.Key(""), "", 0, &second)
		if first.String() != second.String() {
			t.Errorf("first\n%s\nthen\n%s", first.String(), second.String())
		}
	})
}

// transactionLog builds a log of entries that each write one page to the hive.
func transactionLog(sequence uint32, pages map[uint32][]byte, order ...uint32) []byte {
	l := make([]byte, 0x200)
	copy(l, "regf")
	copy(l[4:], u32(sequence, sequence+uint32(len(order))))
	copy(l[20:], u32(1, 5, 6))
	for i, at := range order {
		page := pages[at]
		e := make([]byte, (40+8+len(page)+0x1FF)&^0x1FF)
		copy(e, "HvLE")
		copy(e[4:], u32(uint32(len(e)), 0, sequence+uint32(i), 0x1000, 1))
		copy(e[40:], u32(at, uint32(len(page))))
		copy(e[48:], page)
		l = append(l, e...)
	}
	return l
}

// dirty is a hive whose only value is pending in its log.
func dirty() (committed, log []byte) {
	w := &writer{b: make([]byte, 32)}
	k := w.key("ROOT", noCell, w.value("state", regparser.REG_DWORD, u32(1)))
	w.b = append(w.b, make([]byte, 512-len(w.b))...)
	committed = w.hive(k)
	page := bytes.Replace(append([]byte(nil), w.b...), u32(1<<31|4, 1), u32(1<<31|4, 2), 1)
	return committed, transactionLog(1, map[uint32][]byte{0: page}, 0)
}

// state opens the hive of dirty with the log beside it and reads its value.
func state(t *testing.T, dir string, log []byte) (value uint64, h *Hive) {
	t.Helper()
	committed, _ := dirty()
	path := filepath.Join(dir, "HIVE")
	for name, b := range map[string][]byte{path: committed, path + ".LOG1": log} {
		if err := os.WriteFile(name, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(dir, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	h, err := OpenFile(path, work, true)
	if err != nil {
		t.Fatal(err)
	}
	if k := h.Key(""); k != nil {
		for _, v := range k.Values() {
			value = v.Data().Uint64
		}
	}
	h.Close()
	if left, _ := os.ReadDir(work); len(left) != 0 {
		t.Errorf("%s is left in the work dir", left[0].Name())
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, committed) {
		t.Errorf("the hive itself was changed (%v)", err)
	}
	return value, h
}

func TestOpenFileReplays(t *testing.T) {
	_, log := dirty()
	if value, h := state(t, t.TempDir(), log); value != 2 || !h.Replayed || h.ReplayErr != nil {
		t.Errorf("state = %d, replayed %v (%v), want the 2 of the log", value, h.Replayed, h.ReplayErr)
	}
	for what, change := range map[string][]byte{
		"an entry of no length":      fuzzfile.Change(0x204, 0, 0, 0, 0),
		"four billion pages":         fuzzfile.Change(0x214, 0xFF, 0xFF, 0xFF, 0xFF),
		"a page of 4 GiB":            fuzzfile.Change(0x22C, 0xFF, 0xFF, 0xFF, 0xFF),
		"a page 4 GiB into the hive": fuzzfile.Change(0x228, 0, 0, 0xFF, 0xFF),
	} {
		if value, h := state(t, t.TempDir(), fuzzfile.Patch(log, change)); value != 1 || h.Replayed || h.ReplayErr == nil {
			t.Errorf("%s: state = %d, replayed %v (%v), want the hive as it is", what, value, h.Replayed, h.ReplayErr)
		}
	}
	// a log older than the hive is left out
	old := fuzzfile.Patch(log, append(fuzzfile.Change(4, 0, 0, 0, 0), fuzzfile.Change(0x204, 0, 0, 0, 0)...))
	if value, h := state(t, t.TempDir(), old); value != 1 || h.ReplayErr != nil {
		t.Errorf("an older log: state = %d (%v)", value, h.ReplayErr)
	}
}

// FuzzReplay: whatever is in the log beside a hive, the hive opens and leaves
// nothing behind; without a replay it is the hive as it was.
func FuzzReplay(f *testing.F) {
	_, log := dirty()
	f.Add([]byte(nil))
	f.Add(fuzzfile.Change(0x204, 0, 0, 0, 0))
	f.Fuzz(func(t *testing.T, changes []byte) {
		value, h := state(t, t.TempDir(), fuzzfile.Patch(log, changes))
		if h.Replayed == (h.ReplayErr != nil) {
			t.Errorf("replayed %v (%v)", h.Replayed, h.ReplayErr)
		}
		if !h.Replayed && value != 1 {
			t.Errorf("state = %d without a replay", value)
		}
	})
}
