package wxt

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Get-Sybers/gowindowlicker/internal/fuzzfile"
)

// open opens a database that is in memory only.
func open(t testing.TB, b []byte) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1) // every connection would have a database of its own
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Raw(func(c any) error {
		return c.(interface{ Deserialize([]byte) error }).Deserialize(b)
	}); err != nil {
		t.Fatal(err)
	}
	return db
}

// build makes a database file with SQL statements.
func build(t testing.TB, statements ...string) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.db")
	db, err := sql.Open("sqlite", fileURI(path, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range append([]string{"PRAGMA page_size=512"}, statements...) {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// checkRecord holds a record to what it promises.
func checkRecord(t *testing.T, r *record) {
	t.Helper()
	var times [2]time.Time
	for i, ts := range []string{r.StartTime, r.EndTime, r.LastModified, r.ExpirationTime} {
		v, err := time.Parse(time.RFC3339, ts)
		if ts != "" && err != nil {
			t.Error(err)
		}
		if i < len(times) {
			times[i] = v
		}
	}
	if h, m, ok := strings.Cut(r.Duration, ":"); ok {
		d, err := time.ParseDuration(h + "h" + strings.Replace(m, ":", "m", 1) + "s")
		if err == nil && d != times[1].Sub(times[0]) {
			t.Errorf("duration %s from %s to %s", r.Duration, r.StartTime, r.EndTime)
		}
	}
	if (r.StartTime == "" || r.EndTime == "") && r.Duration != "" {
		t.Errorf("duration %s of no time", r.Duration)
	}
	fuzzfile.CheckJSON(t, r)
}

// lookAlikes are databases with an Activity that is not what Windows writes.
func lookAlikes(t testing.TB) map[string][]byte {
	// a tree of tables with one row, in which every page leads to the next a hundred
	// times: 20 pages with more rows than could ever be read
	const page, levels = 512, 18
	loop := build(t, "CREATE TABLE Activity(Id INT, Payload TEXT)", "INSERT INTO Activity VALUES(1, 'x')")
	leaf := append([]byte(nil), loop[page:2*page]...)
	loop = loop[:page]
	for i := range levels {
		b := make([]byte, page)
		const cells = 70
		b[0] = 5 // a page of an inner level
		binary.BigEndian.PutUint16(b[3:], cells)
		at := page
		for c := range cells {
			at -= 5
			binary.BigEndian.PutUint32(b[at:], uint32(i+3)) // the page behind this one
			b[at+4] = byte(c + 1)
			binary.BigEndian.PutUint16(b[12+2*c:], uint16(at))
		}
		binary.BigEndian.PutUint16(b[5:], uint16(at))
		binary.BigEndian.PutUint32(b[8:], uint32(i+3))
		loop = append(loop, b...)
	}
	loop = append(loop, leaf...)
	binary.BigEndian.PutUint32(loop[28:], levels+2) // pages
	return map[string][]byte{
		"a view without end": build(t, `CREATE VIEW Activity AS WITH RECURSIVE c(Id) AS
			(SELECT 1 UNION ALL SELECT Id+1 FROM c) SELECT Id FROM c`),
		"computed columns": build(t, "CREATE TABLE Activity(n INT, Id AS (n), Payload AS (zeroblob(900000000)))",
			"INSERT INTO Activity(n) VALUES(1)"),
		"pages without end": loop,
	}
}

func TestLookAlikes(t *testing.T) {
	for what, b := range lookAlikes(t) {
		n, err := readActivities(open(t, b), int64(len(b)), "a.db", func(*record) error { return nil })
		if err == nil || n > len(b)/2 {
			t.Errorf("%s: %d rows (%v)", what, n, err)
		}
	}
}

// What Windows had not yet written from the -wal to the database counts as well.
func TestParseDBReadsWAL(t *testing.T) {
	dir := t.TempDir()
	db, err := sql.Open("sqlite", fileURI(filepath.Join(dir, "live.db"), ""))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, s := range []string{"PRAGMA journal_mode=WAL", "CREATE TABLE Activity(Id INT, Payload TEXT)", "PRAGMA wal_checkpoint",
		"INSERT INTO Activity VALUES(1, 'x'), (2, 'y')"} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	seized := filepath.Join(dir, "seized.db")
	for _, suffix := range []string{"", "-wal"} {
		if err := copyFile(filepath.Join(dir, "live.db"+suffix), seized+suffix); err != nil {
			t.Fatal(err)
		}
	}
	var ids []string
	n, err := parseDB(seized, dir, func(r *record) error {
		ids = append(ids, r.Id+r.Payload)
		return nil
	})
	if n != 2 || err != nil || strings.Join(ids, " ") != "1x 2y" {
		t.Errorf("%d rows, %q (%v)", n, ids, err)
	}
}

// A schema whose pages lead to the same ones again keeps SQLite busy for ever, before
// it can be asked for anything.
func TestCheckSchema(t *testing.T) {
	const page = 512
	b := build(t, "CREATE TABLE Activity(Id INT)")
	// page 1 becomes an inner page that leads to page 3 twice, and that has what was
	// on page 1
	b = append(b, make([]byte, page)...)
	third := b[2*page:]
	copy(third, b[:page])
	copy(third, b[100:120])
	copy(b[100:], []byte{5, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 3, 1, 0})
	copy(b[256:], []byte{0, 0, 0, 3, 1})
	binary.BigEndian.PutUint32(b[28:], 3)
	path := filepath.Join(t.TempDir(), "a.db")
	check := func(want string) {
		t.Helper()
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkFile(path); err == nil && want != "" || err != nil && (want == "" || !strings.Contains(err.Error(), want)) {
			t.Errorf("%v, want %q", err, want)
		}
	}
	check("page 3 is in its schema twice")
	if hasActivityTable(path) {
		t.Error("the database was opened")
	}
	b[104] = 0 // no cell, so page 3 is there once
	check("")
	b[16], b[17] = 0, 7
	check("pages of 7 bytes")
}

// The file names of evidence are anything, and mean nothing to SQLite.
func TestParseDBNames(t *testing.T) {
	b, err := os.ReadFile("testdata/ActivitiesCache.db")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{"a?mode=memory.db", "50%41.db", "a#b.db"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Skip(err) // Windows has no ? in a name
		}
		if !hasActivityTable(path) {
			t.Errorf("%s: no Activity table", name)
		}
		// once by way of a copy, once in place: no folder can be made below a file
		for _, work := range []string{dir, path} {
			n, err := parseDB(path, work, func(*record) error { return nil })
			if n != 1 || err != nil {
				t.Errorf("%s: %d rows (%v)", name, n, err)
			}
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "gowxt-*")); len(left) > 0 {
		t.Errorf("copies left behind: %q", left)
	}
}

// FuzzReadActivities: a database damaged in any way gives records or an error, and no
// more of them than it has room for.
func FuzzReadActivities(f *testing.F) {
	base := build(f, `CREATE TABLE Activity(Id BLOB, AppId TEXT, ActivityType INT, StartTime DATETIME, EndTime DATETIME, Payload BLOB, ETag INT)`,
		`INSERT INTO Activity VALUES (x'000102030405060708090a0b0c0d0e0f', '[{"application":"a.exe","platform":"windows_win32"}]', 5,
		1709294400, 1709294490, '{"displayText":"notes.txt"}', 7), (x'01', 'b.exe', 6, 133537680000000000, 0, NULL, 8)`)
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, changes []byte) {
		b := fuzzfile.Patch(base, changes)
		if checkSchema(bytes.NewReader(b)) != nil {
			return // no database is opened that it refuses
		}
		n := 0
		_, _ = readActivities(open(t, b), int64(len(b)), "a.db", func(r *record) error {
			checkRecord(t, r)
			n++
			return nil
		})
		if n > len(b)/2 {
			t.Errorf("%d rows out of %d bytes", n, len(b))
		}
	})
}

// FuzzActivity: whatever the columns hold, a record has times that can be read, and a
// duration that is theirs.
func FuzzActivity(f *testing.F) {
	f.Add(int64(1709294400), int64(1709294490), []byte("0123456789abcdef"),
		`[{"application":"c:\\a.exe","platform":"windows_win32"}]`, `{"displayText":"notes.txt","description":"d"}`)
	f.Add(int64(133537680000000000), int64(133537680900000000), []byte("a"), "plain.exe", "")
	f.Fuzz(func(t *testing.T, start, end int64, id []byte, app, payload string) {
		r := activity(map[string]any{"Id": id, "AppId": app, "StartTime": start, "EndTime": float64(end),
			"LastModifiedTime": app, "Payload": payload}, "a.db")
		checkRecord(t, r)
	})
}
