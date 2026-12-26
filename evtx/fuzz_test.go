package evtx

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

const (
	chunkAt  = 4096 // where the first chunk of a log begins
	recordAt = 512  // and the first record in a chunk
	bodyAt   = recordAt + 24
)

// xml writes binary XML the way Windows does, for a place in a chunk.
type xml struct {
	b  []byte
	at int // of b in the chunk
}

func (x *xml) put(v ...any) {
	for _, v := range v {
		switch v := v.(type) {
		case string:
			for _, u := range utf16.Encode([]rune(v)) {
				x.b = binary.LittleEndian.AppendUint16(x.b, u)
			}
		default:
			x.b, _ = binary.Append(x.b, binary.LittleEndian, v)
		}
	}
}

func (x *xml) name(s string) {
	x.put(uint32(x.at+len(x.b)+4), uint32(0), uint16(0), uint16(len(s)), s, uint16(0))
}

// element writes <name attr="value">content</name>.
func (x *xml) element(name, attr string, value func(), content func()) {
	if attr == "" {
		x.put(uint8(0x01), uint16(0xFFFF), uint32(0))
		x.name(name)
	} else {
		x.put(uint8(0x41), uint16(0xFFFF), uint32(0))
		x.name(name)
		x.put(uint32(0), uint8(0x06))
		x.name(attr)
		value()
	}
	if content == nil {
		x.put(uint8(0x03))
		return
	}
	x.put(uint8(0x02))
	content()
	x.put(uint8(0x04))
}

func (x *xml) text(s string) func() {
	return func() { x.put(uint8(0x05), uint8(1), uint16(len(s)), s) }
}

// subst stands for the value of number id in the template's instance.
func (x *xml) subst(id uint16, kind uint8) func() {
	return func() { x.put(uint8(0x0E), id, kind) }
}

// value is one value of a template instance: its type, and the value or what
// writes it at a place in the chunk.
type value struct {
	kind uint16
	data any
}

// instance writes a template instance; body, when given, defines the template.
func (x *xml) instance(id uint32, body func(), values ...value) {
	x.put([]byte{0x0F, 1, 1, 0, 0x0C, 1}, id)
	if body == nil {
		x.put(uint32(0)) // the definition is somewhere before
	} else {
		x.put(uint32(x.at+len(x.b)+4), uint32(0), [16]byte{}, uint32(0))
		size := len(x.b) - 4
		x.put([]byte{0x0F, 1, 1, 0})
		body()
		x.put(uint8(0))
		binary.LittleEndian.PutUint32(x.b[size:], uint32(len(x.b)-size-4))
	}
	data := &xml{at: x.at + len(x.b) + 4 + 4*len(values)}
	x.put(uint32(len(values)))
	for _, v := range values {
		n := len(data.b)
		if write, ok := v.data.(func(*xml)); ok {
			write(data)
		} else {
			data.put(v.data)
		}
		x.put(uint16(len(data.b)-n), v.kind)
	}
	x.put(data.b, uint8(0))
}

// event is the body of a record of Sysmon's shape, for a place in the chunk: one
// template for the system part, whose last value is the event data, binary XML
// with a template of its own. define says whether the templates come with it.
func event(at int, define bool) []byte {
	x := &xml{at: at}
	system := func() {
		x.element("Event", "xmlns", x.text("http://schemas.microsoft.com/win/2004/08/events/event"), func() {
			x.element("System", "", nil, func() {
				x.element("Provider", "Name", x.text("Microsoft-Windows-Sysmon"), nil)
				x.element("EventID", "Qualifiers", x.subst(1, 6), x.subst(0, 6))
				x.element("Level", "", nil, x.subst(2, 4))
				x.element("TimeCreated", "SystemTime", x.subst(3, 0x11), nil)
				x.element("EventRecordID", "", nil, x.subst(4, 0x0A))
				x.element("Channel", "", nil, x.text("Microsoft-Windows-Sysmon/Operational"))
				x.element("Computer", "", nil, x.subst(5, 1))
				x.element("Security", "UserID", x.subst(6, 0x13), nil)
			})
			x.subst(7, 0x21)()
		})
	}
	eventData := func(x *xml) {
		data := func() {
			x.element("EventData", "", nil, func() {
				for i, name := range []string{"Image", "Guid", "Elevated", "Hash", "Address", "Parent"} {
					x.element("Data", "Name", x.text(name), x.subst(uint16(i), 1))
				}
			})
		}
		if !define {
			data = nil
		}
		x.instance(78, data, value{1, `C:\Users\Zoë\Документы\a.exe`}, value{0x0F, [16]byte{1, 2, 3}}, value{0x0D, uint32(1)},
			value{0x0E, []byte{0xDE, 0xAD}}, value{0x15, uint64(4096)}, value{0, []byte{}})
	}
	if !define {
		system = nil
	}
	x.instance(77, system,
		value{6, uint16(1)}, value{6, uint16(0)}, value{4, uint8(4)}, value{0x11, uint64(133537680000000000)},
		value{0x0A, uint64(5209)}, value{1, "DESKTOP"}, value{0x13, []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}},
		value{0x21, eventData})
	return x.b
}

// eventLog puts records, each a body of binary XML, into a log of one chunk.
func eventLog(bodies ...[]byte) []byte {
	chunk := make([]byte, 0x10000)
	copy(chunk, "ElfChnk\x00")
	binary.LittleEndian.PutUint64(chunk[8:], 1)
	binary.LittleEndian.PutUint64(chunk[16:], uint64(len(bodies)))
	binary.LittleEndian.PutUint32(chunk[40:], 128)
	at := recordAt
	for i, body := range bodies {
		size := 24 + len(body) + 4
		copy(chunk[at:], "**\x00\x00")
		binary.LittleEndian.PutUint32(chunk[at+4:], uint32(size))
		binary.LittleEndian.PutUint64(chunk[at+8:], uint64(i+1))
		copy(chunk[at+24:], body)
		at += size
	}
	head := make([]byte, chunkAt)
	copy(head, "ElfFile\x00")
	binary.LittleEndian.PutUint16(head[36:], 1) // version 3.1
	binary.LittleEndian.PutUint16(head[38:], 3)
	binary.LittleEndian.PutUint16(head[40:], chunkAt)
	return append(head, chunk...)
}

// events parses a log and holds its records to what they promise.
func events(t *testing.T, log []byte) (recs []*record, skipped int) {
	t.Helper()
	n, skipped, err := parseLog(bytes.NewReader(log), "a.evtx", func(r *record) error {
		recs = append(recs, r)
		return nil
	}, nil)
	if n != len(recs) || err != nil && n+skipped > 0 {
		t.Errorf("%d records, it says %d, %d skipped (%v)", len(recs), n, skipped, err)
	}
	size := 0
	for _, r := range recs {
		if _, err := time.Parse(time.RFC3339Nano, r.TimeCreated); r.TimeCreated != "" && err != nil {
			t.Error(err)
		}
		if r.Payload != "" && !json.Valid([]byte(r.Payload)) {
			t.Errorf("payload %q", r.Payload)
		}
		size += len(r.Payload)
		fuzzfile.CheckJSON(t, r)
	}
	if size > 8*maxChunk { // a byte is at most a \u0000 in the payload
		t.Errorf("%d bytes of payload out of a log of %d", size, len(log))
	}
	return recs, skipped
}

func TestParseLog(t *testing.T) {
	first := event(bodyAt, true)
	log := eventLog(first, event(bodyAt+len(first)+4+24, false))
	recs, skipped := events(t, log)
	if len(recs) != 2 || skipped != 0 {
		t.Fatalf("%d records, %d skipped", len(recs), skipped)
	}
	for _, r := range recs {
		want := record{
			EventId: 1, Level: 4, Provider: "Microsoft-Windows-Sysmon", Channel: "Microsoft-Windows-Sysmon/Operational",
			Computer: "DESKTOP", EventRecordId: 5209, TimeCreated: "2024-03-01T12:00:00Z", UserId: "S-1-5-18", SourceFile: "a.evtx",
			// each value under its name, though one of them has none
			Payload: `{"EventData":{"Data":[{"#text":"C:\\Users\\Zoë\\Документы\\a.exe","@Name":"Image"},` +
				`{"#text":"00030201-0000-0000-0000-000000000000","@Name":"Guid"},{"#text":"true","@Name":"Elevated"},` +
				`{"#text":"DEAD","@Name":"Hash"},{"#text":"4096","@Name":"Address"},{"#text":"","@Name":"Parent"}]}}`,
		}
		if *r != want {
			t.Errorf("%+v, want %+v", *r, want)
		}
	}
	// cut off in the second record: the first is still there
	recs, skipped = events(t, log[:chunkAt+bodyAt+len(first)+100])
	if len(recs) != 1 || skipped != 1 {
		t.Errorf("a torn log: %d records, %d skipped, want one of each", len(recs), skipped)
	}
}

// hostile are bodies of records that never let the run end, or ended it.
func hostile() map[string][]byte {
	m := map[string][]byte{}
	write := func(what string, f func(x *xml)) {
		x := &xml{at: bodyAt}
		f(x)
		m[what] = x.b
	}
	// template 1 is an event with this below UserData
	userData := func(x *xml, content func()) func() {
		return func() {
			x.element("Event", "", nil, func() {
				x.element("System", "", nil, func() { x.element("Channel", "", nil, x.text("x")) })
				x.element("UserData", "", nil, content)
			})
		}
	}
	write("four billion arguments", func(x *xml) {
		x.instance(1, userData(x, nil))
		binary.LittleEndian.PutUint32(x.b[len(x.b)-5:], 0xFFFFFFFF)
	})
	write("binary XML of no length, twice a level", func(x *xml) {
		x.instance(1, userData(x, x.subst(0, 0x21)), value{0, ""})
		for range 60 {
			x.b = x.b[:len(x.b)-1]
			x.put([]byte{0x0C, 1}, uint32(1), uint32(0), uint32(2), uint16(0), uint16(0x21), uint16(0), uint16(0x21), uint8(0))
		}
	})
	write("a template in itself", func(x *xml) {
		x.instance(1, userData(x, func() {
			for i := range 60 {
				x.element(string(rune('a'+i%26))+string(rune('a'+i/26)), "", nil, func() {
					x.put([]byte{0x0C, 1}, uint32(1), uint32(0), uint32(0))
				})
			}
		}))
	})
	write("one long value a thousand times", func(x *xml) {
		x.instance(1, userData(x, func() {
			for range 1000 {
				x.element("D", "", nil, x.subst(0, 1))
			}
		}), value{1, strings.Repeat("x", 10000)})
	})
	write("a name of 30000 letters", func(x *xml) {
		x.instance(1, userData(x, func() { x.element(strings.Repeat("n", 30000), "", nil, nil) }))
	})
	return m
}

func TestHostile(t *testing.T) {
	for what, body := range hostile() {
		if recs, skipped := events(t, eventLog(body)); len(recs) != 0 || skipped != 1 {
			t.Errorf("%s: %d records, %d skipped", what, len(recs), skipped)
		}
	}
	// a record of no length, and one number more than there are records
	log := eventLog(event(bodyAt, true))
	binary.LittleEndian.PutUint32(log[chunkAt+recordAt+4:], 0)
	if recs, skipped := events(t, log); len(recs) != 0 || skipped != 1 {
		t.Errorf("a record of no length: %d records, %d skipped", len(recs), skipped)
	}
}

// FuzzParseRecord: whatever binary XML a record holds, it is an event or counts as
// dropped, and an event is never much larger than its record.
func FuzzParseRecord(f *testing.F) {
	small := &xml{at: bodyAt} // Go's fuzzer is at its best with a few hundred bytes
	small.instance(1, func() {
		small.element("Event", "", nil, func() {
			small.element("System", "", nil, func() { small.element("Level", "", nil, small.subst(0, 4)) })
			small.element("EventData", "", nil, func() { small.element("Data", "Name", small.text("a"), small.subst(1, 1)) })
		})
	}, value{4, uint8(4)}, value{1, "x"})
	f.Add(small.b)
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) == 0 || len(body) > 0x10000-bodyAt-4 {
			return // no record, or no room for it in the chunk
		}
		if recs, skipped := events(t, eventLog(body)); len(recs)+skipped != 1 {
			t.Errorf("%d events and %d dropped out of one record", len(recs), skipped)
		}
	})
}

// FuzzParseLog: a log damaged in any way gives the events that are left.
func FuzzParseLog(f *testing.F) {
	first := event(bodyAt, true)
	second := event(bodyAt+len(first)+4+24, false)
	log := eventLog(first, second)
	used := chunkAt + bodyAt + len(first) + 4 + 24 + len(second)
	f.Add([]byte(nil))
	f.Add(fuzzfile.Change(chunkAt+recordAt+4, 0, 0, 0, 0))                 // a record of no length
	f.Add(fuzzfile.Change(chunkAt+16, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0)) // four billion records
	f.Fuzz(func(t *testing.T, changes []byte) {
		damaged := fuzzfile.Patch(log[:used], changes)
		if len(damaged) == used { // it is not cut off
			damaged = append(damaged, log[used:]...)
		}
		recs, _ := events(t, damaged)
		if n := bytes.Count(damaged, []byte("**\x00\x00")); len(recs) > n {
			t.Errorf("%d events out of %d records", len(recs), n)
		}
	})
}
