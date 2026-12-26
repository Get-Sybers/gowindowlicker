package evtx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"

	"www.velocidex.com/golang/evtx"
)

// go-evtx believes every count, length and offset it meets in a chunk. A record
// of no length keeps it at the same place for ever, four billion arguments are
// allocated as they are announced, and binary XML of no length that holds more of
// the same doubles the work with every level: a few bytes in one record end the
// whole run. So every record is walked first, the way go-evtx will, and one that
// it would not survive is blanked out and counts as dropped.

const (
	maxEvent = 1 << 20 // bytes an event may become; its record has 64 KB at most
	maxChunk = 1 << 24 // bytes all events of a chunk may become
	maxSteps = 1 << 20 // tokens and arguments that are walked in a chunk
	maxDepth = 16      // levels of binary XML in binary XML; real events have three
	maxName  = 2 << 10 // bytes of the name of an element or attribute
	node     = 32      // bytes that a token counts for beside its text
)

// readChunk reads the events of a chunk; a record that is not sound comes back
// without one. torn says that the chunk breaks off before its last record.
func readChunk(ch *evtx.Chunk) (records []*evtx.EventRecord, torn bool, err error) {
	if _, err := ch.Fd.Seek(ch.Offset, io.SeekStart); err != nil {
		return nil, false, err
	}
	b := make([]byte, evtx.EVTX_CHUNK_SIZE)
	size, err := io.ReadFull(ch.Fd, b)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, false, err
	}
	first, last := ch.Header.FirstEventRecNumber, ch.Header.LastEventRecNumber
	if last < first {
		return nil, false, nil
	}
	w := &walk{b: b[:size], templates: map[uint32]*template{}, left: maxChunk, steps: maxSteps}
	n := uint64(0) // of records
	for at := evtx.EVTX_CHUNK_HEADER_SIZE; n <= last-first; n++ {
		r := reader{b: w.b, at: at}
		magic, length := r.u32(), r.u32()
		if magic != 0x2A2A || length <= evtx.EVTX_EVENT_RECORD_SIZE || length > size-at {
			torn = true
			break
		}
		if !w.sound(at+evtx.EVTX_EVENT_RECORD_SIZE, at+length) {
			b[at+evtx.EVTX_EVENT_RECORD_SIZE] = 0 // the token that ends binary XML
		}
		at += length
	}
	if n == 0 {
		return nil, torn, nil
	}
	sound := evtx.Chunk{Fd: bytes.NewReader(b)}
	sound.Header.FirstEventRecNumber, sound.Header.LastEventRecNumber = 1, n
	records, err = sound.Parse(math.MinInt) // whatever number a record gives itself
	return records, torn, err
}

// walk goes through the records of one chunk.
type walk struct {
	b           []byte
	templates   map[uint32]*template // that go-evtx knows by now
	added       []uint32             // by the record under way
	left, steps int                  // of what the chunk may take
}

// template is what an instance of a template takes: the size of its own text, and
// the numbers of the values it holds, each as often as it does.
type template struct {
	size   int
	values []uint16
}

// sound tells whether go-evtx can read the binary XML from at to end.
func (w *walk) sound(at, end int) bool {
	w.added = nil
	size, ok := w.fragment(at, end, nil, 0)
	if w.left -= size; ok && w.left >= 0 {
		return true
	}
	for _, id := range w.added { // go-evtx will not see them
		delete(w.templates, id)
	}
	return false
}

// fragment walks the tokens from at on, up to the one that ends them, and returns
// the size of what they become. def is the template that they define, if any.
func (w *walk) fragment(at, end int, def *template, depth int) (size int, ok bool) {
	if depth > maxDepth {
		return 0, false
	}
	r := reader{b: w.b[:end], at: at}
	for {
		switch token := r.u8(); token {
		case 0x01, 0x41: // <element, without and with attributes
			r.skip(6)
			size += w.name(&r)
			if token == 0x41 {
				r.skip(4)
			}
		case 0x05, 0x45: // text
			r.skip(1)
			n := 2 * r.u16()
			r.skip(n)
			size += n
		case 0x06, 0x46: // attribute
			size += w.name(&r)
		case 0x0C: // instance of a template, which no template holds itself
			n, more, ok := w.instance(&r, depth)
			if !ok || def != nil {
				return 0, false
			}
			if size += n; !more {
				return size, true
			}
		case 0x0D, 0x0E: // value of the instance
			id := r.u16()
			if r.u8() == 0 {
				r.skip(1)
			}
			if def != nil {
				def.values = append(def.values, uint16(id))
			}
		case 0x0F: // head of a fragment
			r.skip(3)
		case 0x02, 0x03, 0x04, 0x07, 0x47, 0x08, 0x48, 0x09, 0x49, 0x0A, 0x0B:
		default: // 0x00, the end, or a token that go-evtx ends at
			return size, !r.short
		}
		size += node
		w.steps--
		if r.short || size > maxEvent || w.steps < 0 {
			return 0, false
		}
	}
}

// name passes over the name of an element or attribute and returns its size. It
// stands here, or elsewhere in the chunk if it was used before.
func (w *walk) name(r *reader) int {
	at, name := r.u32(), r
	if at != r.at {
		name = &reader{b: w.b, at: at}
	}
	name.skip(6)
	size := 2*name.u16() + 2
	name.skip(size)
	if name.short || size > maxName {
		r.short = true
	}
	return size
}

// instance walks the instance of a template, and the template where it is defined
// on the spot. more is false when go-evtx reads nothing behind it.
func (w *walk) instance(r *reader, depth int) (size int, more, ok bool) {
	if r.u8() != 1 {
		return 0, false, !r.short
	}
	id := uint32(r.u32())
	if id == 0 {
		return 0, false, !r.short
	}
	defined := r.u32()
	here := defined == r.at
	count := r.u32()
	t := w.templates[id]
	if t == nil {
		if !here { // it was in a record that is damaged
			return 0, false, false
		}
		t = &template{}
		r.skip(16)
		length := r.u32()
		body := r.at
		r.skip(length)
		if r.short {
			return 0, false, false
		}
		if t.size, ok = w.fragment(body, r.at, t, depth+1); !ok {
			return 0, false, false
		}
		w.templates[id], w.added = t, append(w.added, id)
		count = r.u32()
	}
	if r.short || count > (len(r.b)-r.at)/4 {
		return 0, false, false
	}
	kinds := reader{b: r.b, at: r.at}
	r.skip(4 * count)
	if w.steps -= count + len(t.values); w.steps < 0 {
		return 0, false, false
	}
	values := make([]int, count) // their sizes
	for i := range values {
		n, kind := kinds.u16(), kinds.u16()
		values[i] = n + node
		switch kind {
		case 0x04:
			n = 1
		case 0x06:
			n = 2
		case 0x08, 0x14:
			n = 4
		case 0x0A, 0x11, 0x15:
			n = 8
		case 0x0D:
			if n != 8 && n != 4 && n != 2 && n != 1 {
				n = 0
			}
		case 0x13:
			n = 8 + max(0, n-8+3)/4*4
		case 0x21: // binary XML; go-evtx looks for it even where its length is 0
			end := len(r.b)
			if n > 0 {
				end = min(end, r.at+n)
			}
			if values[i], ok = w.fragment(r.at, end, nil, depth+1); !ok {
				return 0, false, false
			}
		}
		r.skip(n)
	}
	size = t.size
	for _, v := range t.values {
		if int(v) < count {
			size += values[v]
		}
	}
	return size, true, !r.short
}

// reader reads numbers; short says that one of them, or something passed over,
// was not all there.
type reader struct {
	b     []byte
	at    int
	short bool
}

func (r *reader) take(n int) []byte {
	if r.at < 0 || n > len(r.b)-r.at {
		r.short = true
		return make([]byte, 4)
	}
	r.at += n
	return r.b[r.at-n:]
}

func (r *reader) skip(n int) { r.take(n) }
func (r *reader) u8() int    { return int(r.take(1)[0]) }
func (r *reader) u16() int   { return int(binary.LittleEndian.Uint16(r.take(2))) }
func (r *reader) u32() int   { return int(binary.LittleEndian.Uint32(r.take(4))) }
