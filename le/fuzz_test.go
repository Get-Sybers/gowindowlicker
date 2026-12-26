package le

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

// FuzzParseBytes: whatever the bytes, a record or an error, never both; its times
// are RFC 3339 or left out.
func FuzzParseBytes(f *testing.F) {
	sample, err := os.ReadFile(filepath.Join("testdata", "sample.lnk"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(sample)
	f.Fuzz(func(t *testing.T, data []byte) {
		rec, err := parseBytes(data, "a.lnk")
		if (rec == nil) == (err == nil) {
			t.Fatalf("record %+v with error %v", rec, err)
		}
		if err != nil {
			return
		}
		for _, ts := range []string{rec.TargetCreated, rec.TargetModified, rec.TargetAccessed} {
			if _, err := time.Parse(time.RFC3339Nano, ts); ts != "" && err != nil {
				t.Error(err)
			}
		}
		fuzzfile.CheckJSON(t, rec)
	})
}
