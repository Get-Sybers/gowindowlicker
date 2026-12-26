// Package hive reads registry hives for the parsers that need one.
//
// regparser trusts the cells: a value of four bytes at the end of the file, an index
// that lists itself or a log entry of no length, each a few bytes to write, ends the
// whole run or never lets it end. Here a walk reads each key once, none deeper than
// Windows nests them, and at most four times what the hive holds. The replay of the
// transaction logs is regparser's.
package hive

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"www.velocidex.com/golang/regparser"

	"github.com/Get-Sybers/gowindowlicker/internal/wintext"
)

const (
	binsAt  = 0x1000            // cell offsets count from the first hive bin
	maxSize = binsAt + 1<<31    // bytes of a hive: offsets have 31 bits
	maxData = 16 << 20          // bytes of a value; the largest real ones have a few hundred KB
	segment = 16344             // bytes; a longer value is stored in segments of this size
	noCell  = uint32(1<<32 - 1) // the offset of a list that is not there

	// the limits of Windows
	maxDepth     = 512       // levels of keys
	maxKeyName   = 2 * 255   // bytes
	maxValueName = 2 * 16383 // bytes
)

// damaged is what Warn says of a hive that a walk was cut short in.
const damaged = "damaged hive: cells that overlap, or keys nested deeper than Windows can; what lies beyond them is left out"

// Hive is an open registry hive.
type Hive struct {
	r        io.ReaderAt
	size     int64
	root     uint32 // offset of the root key
	segments bool   // long values are stored in segments

	// The walk under way: the keys it has met and the bytes it may still read.
	// The cells of a sound hive do not overlap, so a walk that reads four times
	// the size of the hive goes in circles.
	seen map[uint32]bool
	left int64
	// Whether a walk was cut short.
	short bool

	// Of OpenFile: whether transaction logs were replayed, and why not.
	Replayed  bool
	ReplayErr error
	close     func()
}

// Open reads the hive in the size bytes of r.
func Open(r io.ReaderAt, size int64) (*Hive, error) {
	h := &Hive{r: r, size: min(size, maxSize), close: func() {}}
	b := h.read(0, 40)
	if len(b) < 4 || string(b[:4]) != "regf" {
		return nil, errors.New("not a registry hive (no regf signature)")
	}
	if len(b) < 40 {
		return nil, errors.New("the hive ends in its header")
	}
	h.root = le32(b[36:])
	h.segments = le32(b[24:]) >= 4 // the minor version
	return h, nil
}

// Close releases the hive.
func (h *Hive) Close() { h.close() }

// Key looks up a key by its path below the root and starts a new walk there. It
// returns nil when there is no such key.
func (h *Hive) Key(path string) *Key {
	newWalk := func(at uint32) { h.seen, h.left = map[uint32]bool{at: true}, 4*h.size }
	newWalk(h.root)
	k := h.key(h.root)
	for _, name := range regparser.SplitComponents(path) {
		if k == nil {
			return nil
		}
		subs := k.Subkeys()
		i := slices.IndexFunc(subs, func(sub *Key) bool { return strings.EqualFold(sub.Name, name) })
		if i < 0 {
			return nil
		}
		k = subs[i]
	}
	if k != nil {
		newWalk(k.off)
	}
	return k
}

// Key is one key of a hive.
type Key struct {
	Name      string
	LastWrite time.Time // to the second; zero when the key carries none

	hive    *Hive
	off     uint32
	depth   int
	subkeys uint32 // offset of the index
	values  uint32 // offset of the value list
	count   uint32 // of values
}

// Subkeys lists the keys directly below k, in the order of the index. No walk
// gets the same key twice, nor one deeper than Windows nests keys: a caller may
// follow the subkeys down without a limit of its own.
func (k *Key) Subkeys() []*Key {
	h := k.hive
	index := h.index(k.subkeys, true)
	if k.depth == maxDepth && len(index) > 0 {
		h.short = true
		return nil
	}
	var keys []*Key
	for _, off := range index {
		if h.seen[off] {
			continue
		}
		sub := h.key(off)
		if sub == nil {
			continue
		}
		h.seen[off] = true
		sub.depth = k.depth + 1
		keys = append(keys, sub)
	}
	return keys
}

// Values lists the values of k.
func (k *Key) Values() []*Value {
	if k.count == 0 {
		return nil
	}
	h := k.hive
	var values []*Value
	for list := h.cell(k.values, 0, int64(k.count)*4); len(list) >= 4; list = list[4:] {
		if v := h.value(le32(list)); v != nil {
			values = append(values, v)
		}
	}
	return values
}

// Value is one value of a key.
type Value struct {
	Name string // "" for the default value
	Type uint32

	hive *Hive
	size uint32  // of the data; the high bit says that the next field holds it
	data [4]byte // the data, or the offset of its cell
}

// Data reads the value's data. Its Error says when some of it is not in the hive,
// or does not make a number of its type; what there is comes with it.
func (v *Value) Data() *regparser.ValueData {
	d := &regparser.ValueData{Type: v.Type}
	d.Data, d.Error = v.bytes()
	number := func(size int) bool {
		if len(d.Data) != size && d.Error == nil {
			d.Error = fmt.Errorf("a number of %d bytes in %d", size, len(d.Data))
		}
		return len(d.Data) == size
	}
	switch v.Type {
	case regparser.REG_SZ, regparser.REG_EXPAND_SZ:
		d.String = wintext.UTF16(d.Data)
	case regparser.REG_MULTI_SZ:
		for s := range strings.SplitSeq(wintext.UTF16(d.Data), "\x00") {
			if s != "" {
				d.MultiSz = append(d.MultiSz, s)
			}
		}
	case regparser.REG_DWORD:
		if number(4) {
			d.Uint64 = uint64(le32(d.Data))
		}
	case regparser.REG_DWORD_BIG_ENDIAN:
		if number(4) {
			d.Uint64 = uint64(binary.BigEndian.Uint32(d.Data))
		}
	case regparser.REG_QWORD:
		if number(8) {
			d.Uint64 = binary.LittleEndian.Uint64(d.Data)
		}
	}
	return d
}

func (v *Value) bytes() ([]byte, error) {
	h, size, off := v.hive, int64(v.size&^(1<<31)), le32(v.data[:])
	if v.size>>31 != 0 {
		return v.data[:min(size, 4)], nil
	}
	b := h.cell(off, 0, min(size, maxData))
	if size > segment && h.segments && len(b) >= 8 && string(b[:2]) == "db" {
		list := h.cell(le32(b[4:]), 0, int64(le16(b[2:]))*4)
		for b = nil; len(list) >= 4; list = list[4:] {
			b = append(b, h.cell(le32(list), 0, min(segment, min(size, maxData)-int64(len(b))))...)
		}
	}
	if int64(len(b)) < size {
		return b, fmt.Errorf("%d bytes of data, %d of them in the hive", size, len(b))
	}
	return b, nil
}

// key reads the key node at off, or returns nil when there is none.
func (h *Hive) key(off uint32) *Key {
	const size = 76 // of a node before its name
	b := h.cell(off, 0, size)
	if len(b) < size || string(b[:2]) != "nk" {
		return nil
	}
	name := h.cell(off, size, int64(min(le16(b[72:]), maxKeyName)))
	k := &Key{
		Name: text(name, le16(b[2:])&0x20 != 0),
		hive: h, off: off, subkeys: le32(b[28:]), count: le32(b[36:]), values: le32(b[40:]),
	}
	if ft := binary.LittleEndian.Uint64(b[4:]); ft != 0 {
		k.LastWrite = time.Unix(int64(ft/10_000_000)-11644473600, 0)
	}
	return k
}

// value reads the value at off, or returns nil when there is none.
func (h *Hive) value(off uint32) *Value {
	const size = 20 // of a value before its name
	b := h.cell(off, 0, size)
	if len(b) < size || string(b[:2]) != "vk" {
		return nil
	}
	name := h.cell(off, size, int64(min(le16(b[2:]), maxValueName)))
	return &Value{
		Name: text(name, le16(b[16:])&1 != 0),
		Type: le32(b[12:]),
		hive: h, size: le32(b[4:]), data: [4]byte(b[8:12]),
	}
}

// index lists the offsets of the keys in the index at off: a leaf, or a root,
// which lists leaves and nothing else.
func (h *Hive) index(off uint32, root bool) []uint32 {
	head := h.cell(off, 0, 4)
	if len(head) < 4 {
		return nil
	}
	width := 4
	switch string(head[:2]) {
	case "lf", "lh":
		width = 8 // each offset with a hash of the name
	case "li":
	case "ri":
		if !root {
			return nil
		}
	default:
		return nil
	}
	var keys []uint32
	for list := h.cell(off, 4, int64(le16(head[2:]))*int64(width)); len(list) >= width; list = list[width:] {
		if string(head[:2]) == "ri" {
			keys = append(keys, h.index(le32(list), false)...)
		} else {
			keys = append(keys, le32(list))
		}
	}
	return keys
}

// cell reads n bytes of the cell at off, from the byte at skip on, or as many as
// the cell has. What it reads counts against the walk.
func (h *Hive) cell(off uint32, skip, n int64) []byte {
	if off == noCell {
		return nil
	}
	b := h.read(binsAt+int64(off), min(4+skip+n, h.left+1))
	if h.left -= int64(len(b)); h.left < 0 {
		h.left, h.short = 0, true
		return nil
	}
	if len(b) < 4 {
		return nil
	}
	size := int64(int32(le32(b))) // negative for a cell in use
	b = b[:min(int64(len(b)), max(size, -size))]
	if int64(len(b)) < 4+skip {
		return nil
	}
	return b[4+skip:]
}

// read reads up to n bytes at off.
func (h *Hive) read(off, n int64) []byte {
	if n = min(n, h.size-off); n <= 0 {
		return nil
	}
	b := make([]byte, n)
	got, _ := h.r.ReadAt(b, off)
	return b[:got]
}

// text decodes the name of a key or value: Latin-1 when it is compressed, as
// nearly all are, else UTF-16.
func text(b []byte, compressed bool) string {
	if !compressed && len(b)%2 == 0 {
		return wintext.UTF16(b)
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }
