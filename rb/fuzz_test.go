package rb

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

// FuzzParseBytes: whatever the bytes, a $I record or an error, never both. The
// directory scan's header test lets every record through that the parser reads,
// and what a record says makes a $I file again that reads the same.
func FuzzParseBytes(f *testing.F) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "_IQ3K5N7.docx"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(fixture)
	when := time.Date(2018, 1, 30, 15, 30, 7, 0, time.UTC)
	f.Add(makeV1(78706, when, `C:\Users\jo\secret.docx`))
	f.Add(makeV2(1024, when, `D:\data\こんにちは.bin`))
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, err := parseBytes("$I", data)
		if (rec == nil) == (err == nil) {
			t.Fatalf("record %+v with error %v", rec, err)
		}
		if err != nil {
			return
		}
		if !looksLikeRecord(data) {
			t.Error("parsed, but the directory scan passes it over")
		}
		var deleted time.Time
		if rec.DeletedOn != "" {
			if deleted, err = time.Parse(time.RFC3339, rec.DeletedOn); err != nil {
				t.Fatal(err)
			}
		}
		again, err := parseBytes("$I", makeV2(rec.FileSize, deleted, rec.FileName))
		if err != nil || !reflect.DeepEqual(rec, again) {
			t.Errorf("read %+v, written again it reads %+v (%v)", rec, again, err)
		}
		fuzzfile.CheckJSON(t, rec)
	})
}
