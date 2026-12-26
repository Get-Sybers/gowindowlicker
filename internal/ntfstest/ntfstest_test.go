package ntfstest

import (
	"bytes"
	"testing"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"
)

// go-ntfs reads what is built here the way it is meant.
func TestRecordReadsBack(t *testing.T) {
	rec := Record(7, 1, Standard(Filetime), Resident(FileName, "", Name(5, "Zoë.txt", Win32)),
		NonResident(Data, "a stream", 0, 5000, 4, Runs(1, 300, 2, 40, 13, -1)))
	ctx := ntfs.GetNTFSContextFromRawMFT(bytes.NewReader(append(make([]byte, 7*RecordSize), rec...)), 4096, RecordSize)
	entry, err := ctx.GetMFT(7)
	if err != nil {
		t.Fatal(err)
	}
	if n := entry.Record_number(); n != 7 {
		t.Errorf("record %d, want 7", n)
	}
	names := entry.FileName(ctx)
	if len(names) != 1 || names[0].Name() != "Zoë.txt" || names[0].MftReference() != 5 {
		t.Errorf("names %v", names)
	}
	data, err := entry.GetAttribute(ctx, Data, -1, "a stream")
	if err != nil {
		t.Fatal(err)
	}
	runs := data.RunList()
	if len(runs) != 3 || data.DataSize() != 5000 || data.Runlist_vcn_end() != 15 {
		t.Fatalf("%d runs for %d bytes up to cluster %d", len(runs), data.DataSize(), data.Runlist_vcn_end())
	}
	for i, want := range []struct{ first, length int64 }{{300, 1}, {40, 2}, {40, 13}} { // a hole stays where it is
		if runs[i].Offset != want.first || runs[i].Length != want.length {
			t.Errorf("run %d: %d clusters from %d, want %d from %d", i, runs[i].Length, runs[i].Offset, want.length, want.first)
		}
	}
}

func TestFolderReadsBack(t *testing.T) {
	a, b := Entry(10, Name(5, "a", Win32)), Entry(11, Name(5, "b", Win32))
	ctx := ntfs.GetNTFSContextFromRawMFT(bytes.NewReader(append(make([]byte, 5*RecordSize), Record(5, 3, Folder(a, b))...)), 4096, RecordSize)
	entry, err := ctx.GetMFT(5)
	if err != nil {
		t.Fatal(err)
	}
	node, err := ntfs.DecodeSTANDARD_INDEX_HEADER(ctx, bytes.NewReader(FolderNode(a, b)), 0, 4096)
	if err != nil {
		t.Fatal(err)
	}
	for what, records := range map[string][]*ntfs.INDEX_RECORD_ENTRY{"in the record": entry.Dir(ctx), "in a node": node.Node().GetRecords(ctx)} {
		if len(records) != 2 || records[0].File().Name() != "a" || records[1].MftReference() != 11 {
			t.Errorf("%s: %d entries", what, len(records))
		}
	}
}
