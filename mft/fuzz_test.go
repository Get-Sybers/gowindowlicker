package mft

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
	nt "github.com/Get-Sybers/gowindowlicker/internal/ntfstest"
)

// table builds a $MFT: the root is record 5, a directory in it 6, and in that 7, a
// file with a hard link and three alternate streams, one of them in an extension
// record; 9 is a file whose stream lies in compressed clusters.
func table() []byte {
	return bytes.Join([][]byte{
		nt.Record(0, 1, nt.Standard(nt.Filetime), name(5, "$MFT", nt.Win32AndDOS)),
		make([]byte, 4*nt.RecordSize),
		nt.Record(5, 3, nt.Standard(nt.Filetime), name(5, ".", nt.Win32AndDOS)),
		nt.Record(6, 3, nt.Standard(nt.Filetime), name(5, "4C52~1", nt.DOS), name(5, "Документы", nt.Win32)),
		nt.Record(7, 1, nt.Standard(nt.Filetime), nt.Resident(nt.AttributeList, "", nt.ListEntry(nt.Data, 0, 8, 0)),
			name(6, "report.docx", nt.Win32), name(5, "link.docx", nt.Win32),
			nt.Resident(nt.Data, "", nil), nt.Resident(nt.Data, "Zone.Identifier", []byte("[ZoneTransfer]")),
			nt.NonResident(nt.Data, "payload", 0, 1<<20, 0, nt.Runs(255, 4096))),
		nt.Record(8, 1, nt.Resident(nt.Data, "extra", []byte("stream"))),
		nt.Record(9, 0, nt.Standard(0), name(6, "a.log", nt.Win32AndDOS),
			nt.NonResident(nt.Data, "", 0, 70000, 4, nt.Runs(10, 32, 6, -1))),
	}, nil)
}

func name(parent uint64, name string, space byte) []byte {
	return nt.Resident(nt.FileName, "", nt.Name(parent, name, space))
}

// parsed parses a table and holds its records to what they promise.
func parsed(t *testing.T, b []byte) []record {
	t.Helper()
	var out bytes.Buffer
	n, err := parseReaderAt("$MFT", bytes.NewReader(b), int64(len(b)), 1024, 4096, &emitter{enc: json.NewEncoder(&out)})
	if err != nil {
		t.Fatal(err)
	}
	var recs []record
	for dec := json.NewDecoder(&out); dec.More(); {
		var r record
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	if n != len(recs) {
		t.Errorf("%d records, it says %d", len(recs), n)
	}
	for _, r := range recs {
		for _, ts := range []string{r.Created0x10, r.Created0x30, r.LastModified0x10, r.LastModified0x30,
			r.LastRecordChange0x10, r.LastRecordChange0x30, r.LastAccess0x10, r.LastAccess0x30} {
			if _, err := time.Parse(time.RFC3339Nano, ts); ts != "" && err != nil {
				t.Error(err)
			}
		}
		if r.FileSize < 0 {
			t.Errorf("%s has %d bytes", r.FileName, r.FileSize)
		}
	}
	return recs
}

func TestParseReaderAt(t *testing.T) {
	recs := parsed(t, table())
	var got []string
	for _, r := range recs {
		got = append(got, fmt.Sprintf("%d %s %s %d", r.EntryNumber, r.ParentPath, r.FileName, r.FileSize))
	}
	want := []string{
		"0 / $MFT 0", "5 / . 0", "6 / Документы 0",
		"7 /Документы report.docx 0", // empty, whatever its streams hold
		"7 /Документы report.docx:extra 6", "7 /Документы report.docx:Zone.Identifier 14", "7 /Документы report.docx:payload 1048576",
		"9 /Документы a.log 70000",
	}
	if !slices.Equal(got, want) {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	file, deleted := recs[3], recs[len(recs)-1]
	if file.Created0x10 != "2024-03-01T12:00:00Z" || !file.USecZeros || !file.HasAds || !file.InUse || file.NameType != "Win32,Win32" {
		t.Errorf("%+v", file)
	}
	// a time that was never set is no time, and before none
	if deleted.Created0x10 != "" || deleted.Created0x30 != "2024-03-01T12:00:00Z" || deleted.SILtFN || deleted.USecZeros || deleted.InUse {
		t.Errorf("%+v", deleted)
	}
}

// Records that go-ntfs does not survive: the file is still there.
func TestHostileRecords(t *testing.T) {
	standard := nt.Standard(nt.Filetime)
	for what, a := range map[string][]byte{
		"a unit of 2^63 clusters":                             nt.NonResident(nt.Data, "", 0, 100, 63, nt.Runs(1, 1, 1, 2)),
		"the name of a file in clusters, with a unit of 2^63": nt.NonResident(nt.FileName, "", 0, 100, 63, nt.Runs(1, 1, 1, 2)),
		"a run of -2^51 clusters": nt.NonResident(nt.AttributeList, "", 0, 100, 4, // with 1 before, and behind it as many as make the 16 of a unit
			[]byte{0x11, 1, 1, 0x08, 0, 0, 0, 0, 0, 0, 0xF8, 0xFF, 0x17, 15, 0, 0, 0, 0, 0, 8, 1, 0}),
		"a list of one-byte entries":  nt.Resident(nt.AttributeList, "", bytes.Repeat([]byte{1, 0}, 300)),
		"a list larger than its room": append(nt.Resident(nt.AttributeList, "", nil)[:16], 0, 1, 0, 0, 24, 0, 0, 0),
	} {
		b := append(make([]byte, 5*nt.RecordSize), nt.Record(5, 3, standard, a, name(5, "x", nt.Win32AndDOS))...)
		if recs := parsed(t, b); len(recs) != 1 || recs[0].FileName != "x" {
			t.Errorf("%s: %+v", what, recs)
		}
	}
}

// FuzzParseReaderAt: a $MFT damaged in any way gives records, each with times that
// are none or can be read, and no more of them than it has room for.
func FuzzParseReaderAt(f *testing.F) {
	base := table()
	var parts [][2]int
	for _, n := range []int{5, 6, 7, 8, 9} {
		at := n * nt.RecordSize
		parts = append(parts, [2]int{at, at + int(binary.LittleEndian.Uint16(base[at+24:]))})
	}
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		recs := parsed(t, fuzzfile.Patch(base, changes, parts...))
		if len(recs) > len(base)/26 { // the size of an entry of an attribute list
			t.Errorf("%d records out of %d bytes", len(recs), len(base))
		}
		for _, r := range recs {
			fuzzfile.CheckJSON(t, &r)
		}
	})
}
