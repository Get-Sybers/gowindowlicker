package ese

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/go-ese/parser"

	"github.com/Get-Sybers/gopinfo/tstamp"
)

// database is an open ESE database. go-ese walks its pages and reads its catalog,
// through a reader that keeps pages from it that it would not survive; the rows
// are decoded here. go-ese's own decoder slices a row by offsets that it finds in
// it, and a wrong one ends the whole run.
type database struct {
	*parser.Catalog
	ctx   *parser.ESEContext
	pages *pages
}

func openDatabase(r io.ReaderAt) (*database, error) {
	p := &pages{r: r}
	ctx, err := parser.NewESEContext(p)
	if err != nil {
		return nil, fmt.Errorf("not a readable ESE database: %w", err)
	}
	p.size = ctx.PageSize
	// the page format of Windows 7 for large pages
	p.wide = ctx.Version == 0x620 && ctx.Revision >= 17 && ctx.PageSize > 8192
	cat, err := parser.ReadCatalog(ctx)
	if err != nil {
		return nil, fmt.Errorf("catalog read failed: %w", err)
	}
	return &database{Catalog: cat, ctx: ctx, pages: p}, nil
}

// table returns the named table, or nil.
func (d *database) table(name string) *parser.Table {
	t, _ := d.Tables.Get(name)
	table, _ := t.(*parser.Table)
	return table
}

// columns lists the columns of the named table. An identifier belongs to one
// column; a damaged catalog that names it again does not multiply every row.
func (d *database) columns(name string) []*parser.ColumnSpec {
	t := d.table(name)
	if t == nil {
		return nil
	}
	seen := map[uint32]bool{}
	var cols []*parser.ColumnSpec
	for _, c := range t.Columns {
		if !seen[c.Identifier] {
			seen[c.Identifier] = true
			cols = append(cols, c)
		}
	}
	return cols
}

// dump hands every row of the named table to cb.
func (d *database) dump(name string, cb func(row *ordereddict.Dict) error) error {
	t := d.table(name)
	if t == nil {
		return fmt.Errorf("table %q not found", name)
	}
	layout := newLayout(d.columns(name))
	return parser.WalkPages(d.ctx, int64(t.FatherDataPageNumber),
		func(_ *parser.PageHeader, _ int64, v *parser.Value) error {
			return cb(layout.row(v.Buffer, v.Flags&parser.TAG_COMMON > 0))
		})
}

// pages is the reader go-ese gets. It reads a page at a time and cuts the list of
// its values off before the first that does not lie within the page, or that lies
// over others: go-ese copies each of them, up to 65535 of 32 KB from one page.
type pages struct {
	r       io.ReaderAt
	size    int64 // of a page; 0 until the header is read
	wide    bool
	damaged int // pages with a list that was cut off

	at   int64 // offset of the page in buf
	buf  []byte
	seen map[int64]bool // damaged pages that are counted
}

func (p *pages) ReadAt(b []byte, off int64) (int, error) {
	if p.size == 0 || off < p.size {
		return p.r.ReadAt(b, off)
	}
	n := 0
	for n < len(b) {
		at := off - off%p.size
		if p.buf == nil || at != p.at {
			p.load(at)
		}
		if off-at >= int64(len(p.buf)) {
			return n, io.EOF
		}
		c := copy(b[n:], p.buf[off-at:])
		n, off = n+c, off+int64(c)
	}
	return n, nil
}

func (p *pages) load(at int64) {
	b := make([]byte, p.size)
	n, _ := p.r.ReadAt(b, at)
	p.at, p.buf = at, b[:n]
	head, mask := 40, 0x1FFF
	if p.wide {
		head, mask = 80, 0x7FFF
	}
	if n < head {
		return
	}
	values := int(binary.LittleEndian.Uint16(b[34:]))
	good := 0
	if n == len(b) { // else the list, at the end of the page, is not there
		end := n - 4*values
		left := end - head
		for ; good < values && left >= 0; good++ {
			tag := n - 4*good - 4
			size := int(binary.LittleEndian.Uint16(b[tag:])) & mask
			off := int(binary.LittleEndian.Uint16(b[tag+2:])) & mask
			if left -= size; left < 0 || head+off+size > end || p.wide && size == 1 {
				break
			}
		}
	}
	if good == values {
		return
	}
	binary.LittleEndian.PutUint16(b[34:], uint16(good))
	if p.seen == nil {
		p.seen = map[int64]bool{}
	}
	if !p.seen[at] {
		p.seen[at] = true
		p.damaged++
	}
}

// layout is the columns of a table as a row stores them: fixed ones up to
// identifier 127, one behind the other; variable ones up to 255, behind a list of
// where each ends; and tagged ones, only those that the row has, behind a list of
// their identifiers and offsets.
type layout struct {
	untagged []*parser.ColumnSpec // in the order of the catalog
	tagged   map[uint32]*parser.ColumnSpec
}

func newLayout(cols []*parser.ColumnSpec) *layout {
	l := &layout{tagged: map[uint32]*parser.ColumnSpec{}}
	for _, c := range cols {
		if c.Identifier > 255 {
			l.tagged[c.Identifier] = c
		} else {
			l.untagged = append(l.untagged, c)
		}
	}
	return l
}

// row decodes a row; a column whose data is not there is left out. common says
// that the row's key shares its beginning with the one before.
func (l *layout) row(b []byte, common bool) *ordereddict.Dict {
	row := ordereddict.NewDict()
	at := 0
	if common {
		at = 2
	}
	at += 2 + u16(b, at) // the key
	head := cut(b, at, at+4)
	if head == nil {
		return row
	}
	lastFixed, lastVariable := min(int(head[0]), 127), int(head[1])
	fixed, list := at+4, at+u16(head, 2)
	data := list + 2*max(0, lastVariable-127)
	start := 0 // of the next variable column in data
	for _, c := range l.untagged {
		id := int(c.Identifier)
		switch {
		case id <= lastFixed:
			size := int(min(c.SpaceUsage, 1<<16))
			if v, ok := fixedValue(c, cut(b, fixed, fixed+size)); ok {
				row.Set(c.Name, v)
			}
			fixed += size
		case id > 127 && id <= lastVariable:
			end := u16(b, list+2*(id-128))
			if end&0x8000 != 0 {
				row.Set(c.Name, nil)
				continue
			}
			v := cut(b, data+start, data+end)
			start = end
			switch c.Type {
			case "Binary":
				row.Set(c.Name, hex.EncodeToString(v))
			case "Text":
				row.Set(c.Name, parser.ParseText(bytes.NewReader(v), 0, int64(len(v)), c.Flags))
			}
		}
	}
	l.setTagged(row, cut(b, data+start, len(b)))
	return row
}

// setTagged sets the tagged columns that lie in b.
func (l *layout) setTagged(row *ordereddict.Dict, b []byte) {
	const offset, flags = 0x1FFF, 0xC000
	first := u16(b, 2) & offset // the end of the list
	for at := 0; at+4 <= min(first, len(b)); at += 4 {
		c := l.tagged[uint32(u16(b, at))]
		start, end := u16(b, at+2)&offset, len(b)
		if at+4 < first {
			end = u16(b, at+6) & offset
		}
		if u16(b, at+2)&flags != 0 {
			start++ // a byte of flags before the data
		}
		v := cut(b, start, end)
		if c == nil || v == nil {
			continue
		}
		switch c.Type {
		case "Binary", "Long Binary":
			row.Set(c.Name, hex.EncodeToString(v))
		case "Long Text":
			row.Set(c.Name, longText(v, c.Flags))
		default:
			if v, ok := fixedValue(c, v); ok {
				row.Set(c.Name, v)
			}
		}
	}
}

// longText decodes a long text. go-ese appends to the bytes it is given, over the
// first of the next column, so it does not get the room; and it prints a line on
// stdout, where the records may be, for the one compression it does not know.
func longText(b []byte, flags uint32) string {
	const lzxpress = 0x18
	if len(b) > 1 && b[0] == lzxpress {
		s, _, _ := strings.Cut(string(b), "\x00")
		return s
	}
	return parser.ParseLongText(b[:len(b):len(b)], flags)
}

// fixedValue decodes a column of a type that has one size. ok is false for any
// other, and when b does not hold it.
func fixedValue(c *parser.ColumnSpec, b []byte) (v any, ok bool) {
	size := map[string]int64{
		"Boolean": 1, "Signed byte": 1, "Signed short": 2, "Unsigned short": 2, "Signed long": 4, "Unsigned long": 4,
		"Long long": 8, "Currency": 8, "Single precision FP": 4, "Double precision FP": 8, "DateTime": 8, "GUID": 16,
	}[c.Type]
	if c.Type == "Binary" && c.SpaceUsage < 1024 {
		size = c.SpaceUsage
	}
	if size == 0 || size != c.SpaceUsage || int64(len(b)) < size {
		return nil, false
	}
	le := binary.LittleEndian
	switch c.Type {
	case "Boolean":
		return b[0] > 0, true
	case "Signed byte":
		return b[0], true
	case "Signed short":
		return int16(le.Uint16(b)), true
	case "Unsigned short":
		return le.Uint16(b), true
	case "Signed long":
		return int32(le.Uint32(b)), true
	case "Unsigned long":
		return le.Uint32(b), true
	case "Long long", "Currency":
		return le.Uint64(b), true
	case "Single precision FP":
		return math.Float32frombits(le.Uint32(b)), true
	case "Double precision FP":
		return math.Float64frombits(le.Uint64(b)), true
	case "DateTime":
		return dateTime(le.Uint64(b), c.Flags), true
	case "GUID":
		return fmt.Sprintf("{%08x-%04x-%04x-%x-%x}", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8:10], b[10:16]), true
	}
	return bytes.Clone(b[:size]), true // Binary
}

// dateTime decodes a DateTime: a FILETIME when the column has the flag for it,
// else the days since 30 December 1899, as a float. nil stands for a time that a
// timestamp has no room for.
func dateTime(v uint64, flags uint32) any {
	var t time.Time
	switch flags {
	case 1:
		t = time.Unix(int64(v)/10_000_000-11644473600, 0).UTC()
	case 0:
		days := math.Float64frombits(v)
		if !(math.Abs(days) < 4_000_000) {
			return nil
		}
		t = time.Unix(int64(days*24*60*60)-2208988800-2*24*60*60, 0).UTC()
	default:
		return v
	}
	if tstamp.RFC3339Nano(t) == "" {
		return nil
	}
	return t
}

// cut returns b from start up to end, or nil when that does not lie within b.
func cut(b []byte, start, end int) []byte {
	if start < 0 || end < start || end > len(b) {
		return nil
	}
	return b[start:end]
}

// u16 reads a number at off, 0 beyond the end.
func u16(b []byte, off int) int {
	if v := cut(b, off, off+2); v != nil {
		return int(binary.LittleEndian.Uint16(v))
	}
	return 0
}
