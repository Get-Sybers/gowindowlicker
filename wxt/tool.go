// gowxt — Linux-native Windows Timeline (ActivitiesCache.db) parser for the
// DX_DFIR pipeline.
//
// Reads the Windows Timeline SQLite database (ActivitiesCache.db) with
// modernc.org/sqlite (pure Go, no cgo) and emits one record per row of the
// Activity table — the executable from AppId, the display text / content info
// from Payload, the StartTime/EndTime/LastModified/Expiration timestamps,
// activity type — as CSV or JSONL. It runs on Linux with no .NET,
// no shell and no libc.
//
// SQLite needs a writable working area (journal/WAL/temp), but the pipeline
// mounts the input read-only under a read-only rootfs. gowxt copies the DB (with
// what its -wal holds) into --work-dir (a writable tmpfs) and opens the copy,
// falling back to an immutable read-only open when the work dir is not writable.
//
// Scope: the Activity table (the timeline's core). Columns derived from
// providers other than the DB itself, or that this schema does not carry, are
// omitted rather than faked. Timestamps in ActivitiesCache.db are Unix epoch
// seconds; they are rendered RFC3339 UTC (empty when zero).
//
// With no arguments the binary runs the container-framework batch mode (the shared
// batch package): it reads GOWXT_INPUT_DIR / GOWXT_OUT_DIR / GOWXT_FORCE /
// GOWXT_FORMAT, finds every ActivitiesCache database under the input tree,
// writes one output folder per database and prints one JSON summary line. The
// argv flags below are the debug pass-through.
//
// argv exit codes: 0 = parsed; 1 = usage or fatal error; 2 = at least one DB
// failed. Batch mode uses the uniform 0/1/2/3 table.
package wxt

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite" // and registers the sqlite driver for database/sql

	batch "github.com/Get-Sybers/gopinfo/framework"
	"github.com/Get-Sybers/gopinfo/tstamp"
	"github.com/Get-Sybers/gowindowlicker/internal/contain"
	"github.com/Get-Sybers/gowindowlicker/origin"
)

type record struct {
	SourceFile       string `json:"SourceFile"`
	Id               string `json:"Id"`
	Executable       string `json:"Executable"`
	DisplayText      string `json:"DisplayText"`
	ContentInfo      string `json:"ContentInfo"`
	ActivityType     int64  `json:"ActivityType"`
	StartTime        string `json:"StartTime"`
	EndTime          string `json:"EndTime"`
	Duration         string `json:"Duration"`
	LastModified     string `json:"LastModifiedTime"`
	ExpirationTime   string `json:"ExpirationTime"`
	IsLocalOnly      int64  `json:"IsLocalOnly"`
	PlatformDevice   string `json:"PlatformDeviceId"`
	PackageIdHash    string `json:"PackageIdHash"`
	ETag             int64  `json:"ETag"`
	Payload          string `json:"Payload"`
	ClipboardPayload string `json:"ClipboardPayload"`
	origin.Identity
}

var csvHeader = []string{
	"SourceFile", "Id", "Executable", "DisplayText", "ContentInfo", "ActivityType",
	"StartTime", "EndTime", "Duration", "LastModifiedTime", "ExpirationTime",
	"IsLocalOnly", "PlatformDeviceId", "PackageIdHash", "ETag", "Payload", "ClipboardPayload",
}

func (r *record) csvRow() []string {
	return []string{
		r.SourceFile, r.Id, r.Executable, r.DisplayText, r.ContentInfo,
		strconv.FormatInt(r.ActivityType, 10), r.StartTime, r.EndTime, r.Duration,
		r.LastModified, r.ExpirationTime, strconv.FormatInt(r.IsLocalOnly, 10),
		r.PlatformDevice, r.PackageIdHash, strconv.FormatInt(r.ETag, 10),
		r.Payload, r.ClipboardPayload,
	}
}

// toEpochSeconds returns the value as Unix epoch seconds, converting a plausibly-
// FILETIME value (100-ns since 1601, ~1.1e17 for a modern date) so both
// epoch-seconds and FILETIME rows are handled consistently everywhere (timestamps
// AND durations). ok=false for a zero/absent value.
func toEpochSeconds(v interface{}) (int64, bool) {
	n, ok := asInt(v)
	if !ok || n == 0 {
		return 0, false
	}
	if n > 100_000_000_000_000 { // FILETIME, not Unix seconds
		return n/10_000_000 - 11644473600, true
	}
	return n, true
}

// unixTS renders an ActivitiesCache timestamp as RFC3339 UTC, or "" when
// zero/absent.
func unixTS(v interface{}) string {
	n, ok := toEpochSeconds(v)
	if !ok {
		return ""
	}
	return tstamp.RFC3339Nano(time.Unix(n, 0))
}

func asInt(v interface{}) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case float64:
		return int64(t), math.Abs(t) < 1<<63
	case []byte:
		n, err := strconv.ParseInt(strings.TrimSpace(string(t)), 10, 64)
		return n, err == nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(t), 10, 64)
		return n, err == nil
	}
	return 0, false
}

func asString(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case []byte:
		return string(t)
	default:
		return fmt.Sprint(t)
	}
}

// guid renders the Id column: a 16-byte blob is a GUID, otherwise the value as
// text (schemas vary; never guess a shape that isn't there).
func guid(v interface{}) string {
	b, ok := v.([]byte)
	if !ok || len(b) != 16 {
		return asString(v)
	}
	// ActivitiesCache stores the GUID big-endian as text bytes in most builds;
	// present it as canonical hex groups from the raw bytes.
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]), hex.EncodeToString(b[4:6]), hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]), hex.EncodeToString(b[10:16]))
}

// execFromAppId pulls the windows_win32 application path out of the AppId JSON
// array ([{"application","platform"}...]); falls back to the first entry.
func execFromAppId(appid string) string {
	appid = strings.TrimSpace(appid)
	if appid == "" || appid[0] != '[' {
		return appid
	}
	var entries []struct {
		Application string `json:"application"`
		Platform    string `json:"platform"`
	}
	if json.Unmarshal([]byte(appid), &entries) != nil || len(entries) == 0 {
		return appid
	}
	for _, e := range entries {
		if e.Platform == "windows_win32" && e.Application != "" {
			return e.Application
		}
	}
	return entries[0].Application
}

// fromPayload extracts (displayText, contentInfo) out of the Payload JSON.
func fromPayload(payload string) (string, string) {
	payload = strings.TrimSpace(payload)
	if payload == "" || payload[0] != '{' {
		return "", ""
	}
	var p map[string]interface{}
	if json.Unmarshal([]byte(payload), &p) != nil {
		return "", ""
	}
	display := firstStr(p, "displayText", "appDisplayName")
	content := firstStr(p, "description", "contentUri", "contentType")
	return display, content
}

func firstStr(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func durationOf(start, end interface{}) string {
	// derive from the CONVERTED instants so a FILETIME-stored DB isn't off by ~1e7
	s, _ := toEpochSeconds(start)
	e, _ := toEpochSeconds(end)
	if unixTS(start) == "" || unixTS(end) == "" || e < s {
		return ""
	}
	total := e - s
	return fmt.Sprintf("%02d:%02d:%02d", total/3600, (total%3600)/60, total%60)
}

// openActivitiesDB opens the ActivitiesCache DB. Because the rootfs and input
// are read-only but SQLite wants a writable working area, it copies the DB (with
// what its -wal holds) into workDir and opens the copy; if workDir is not
// writable it falls back to an immutable read-only open (which cannot see an
// un-checkpointed -wal, noted on stderr). Returns the DB and a cleanup func.
func openActivitiesDB(path, workDir string) (*sql.DB, func(), error) {
	file, params, cleanup := path, readOnly, func() {}
	if copied, err := copyForWork(path, workDir); err == nil {
		file, params = copied, ""
		cleanup = func() { os.RemoveAll(filepath.Dir(copied)) }
	} else {
		fmt.Fprintf(os.Stderr, "gowxt: work dir %s not usable (%v); opening %s read-only immutable "+
			"(an un-checkpointed -wal is not seen)\n", workDir, err, filepath.Base(path))
	}
	db, err := openSound(file, params)
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	return db, func() { db.Close(); cleanup() }, nil
}

// openSound opens a database file once checkSchema has found that SQLite can.
func openSound(file, params string) (*sql.DB, error) {
	if err := checkFile(file); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", fileURI(file, params))
	if err != nil {
		return nil, err
	}
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// readOnly are the parameters for a database that nothing may be written beside.
const readOnly = "?mode=ro&immutable=1"

// fileURI names a file to SQLite, with parameters. A % in its name, a ? or a # would
// be taken for the URI's own, and another file opened: "a" for "a?.db".
func fileURI(path, params string) string {
	return "file:" + strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(path) + params
}

// copyForWork copies a database into a folder of its own, as one file: what its -wal
// holds is written into it.
func copyForWork(path, workDir string) (string, error) {
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(workDir, "gowxt-")
	if err != nil {
		return "", err
	}
	dst := filepath.Join(dir, "ActivitiesCache.db")
	if err = copyFile(path, dst); err == nil && copyFile(path+"-wal", dst+"-wal") == nil {
		dst, err = settle(dst)
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dst, nil
}

// settle writes a database and its -wal into one file beside it, for checkSchema to
// see what SQLite will. A backup copies the pages without reading the schema first.
func settle(path string) (string, error) {
	size, err := sizeOf(path)
	if err != nil {
		return "", err
	}
	db, err := sql.Open("sqlite", fileURI(path, ""))
	if err != nil {
		return "", err
	}
	defer db.Close()
	conn, err := db.Conn(context.Background())
	if err != nil {
		return "", err
	}
	defer conn.Close()
	settled := path + "-settled"
	err = conn.Raw(func(c any) error {
		b, err := c.(interface {
			NewBackup(uri string) (*sqlite.Backup, error)
		}).NewBackup(fileURI(settled, ""))
		if err != nil {
			return err
		}
		more, err := b.Step(1)
		if pages := int64(b.PageCount()); more && pages*512 > size {
			err = fmt.Errorf("a database of %d pages in %d bytes", pages, size)
		}
		if more && err == nil {
			_, err = b.Step(-1)
		}
		return errors.Join(err, b.Finish())
	})
	return settled, err
}

// sizeOf returns the size of a database with its -wal.
func sizeOf(path string) (int64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	size := st.Size()
	if st, err := os.Stat(path + "-wal"); err == nil {
		size += st.Size()
	}
	return size, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// parseDB reads the Activity table and streams a record per row.
func parseDB(path, workDir string, emit func(*record) error) (int, error) {
	size, err := sizeOf(path)
	if err != nil {
		return 0, err
	}
	db, done, err := openActivitiesDB(path, workDir)
	if err != nil {
		return 0, err
	}
	defer done()
	return readActivities(db, size, filepath.Base(path), emit)
}

// checkFile is checkSchema for a file.
func checkFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return checkSchema(f)
}

// checkSchema walks the pages of a database file that SQLite reads the schema from,
// before all else. In a sound one no page is there twice. SQLite does not ask, and
// follows pages that lead to the same ones again without end.
func checkSchema(db io.ReaderAt) error {
	head := make([]byte, 100) // of the file, which page 1 begins with
	if _, err := db.ReadAt(head, 0); err != nil {
		return fmt.Errorf("no database header: %w", err)
	}
	size := int64(binary.BigEndian.Uint16(head[16:]))
	if size == 1 {
		size = 1 << 16
	}
	if size < 512 {
		return fmt.Errorf("no database has pages of %d bytes", size)
	}
	seen := map[uint32]bool{1: true}
	for next := []uint32{1}; len(next) > 0; {
		n := next[len(next)-1]
		next = next[:len(next)-1]
		page := make([]byte, size)
		if _, err := db.ReadAt(page, (int64(n)-1)*size); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		tree := page
		if n == 1 {
			tree = page[len(head):]
		}
		if tree[0] != 5 { // of an inner page; no other leads to more
			continue
		}
		leads := []uint32{binary.BigEndian.Uint32(tree[8:])}
		cells := int(binary.BigEndian.Uint16(tree[3:]))
		for list := tree[12:]; cells > 0 && len(list) >= 2; list, cells = list[2:], cells-1 {
			if at := int(binary.BigEndian.Uint16(list)); at+4 <= len(page) {
				leads = append(leads, binary.BigEndian.Uint32(page[at:]))
			}
		}
		for _, n := range leads {
			if seen[n] {
				return fmt.Errorf("the database is damaged: page %d is in its schema twice", n)
			}
			seen[n] = true
			next = append(next, n)
		}
	}
	return nil
}

// checkActivity refuses an Activity that is no plain table. A database is evidence and
// may be made to harm: Activity can be a view that never ends, or have columns that
// are computed, a gigabyte in each row.
func checkActivity(db *sql.DB) error {
	var kind string
	err := db.QueryRow(`PRAGMA main.table_list("Activity")`).Scan(new(any), new(any), &kind, new(any), new(any), new(any))
	if err != nil {
		return fmt.Errorf("no Activity table: %w", err)
	}
	if kind != "table" {
		return fmt.Errorf("the Activity of this database is a %s, not a table", kind)
	}
	rows, err := db.Query(`PRAGMA main.table_xinfo("Activity")`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var hidden int
		if err := rows.Scan(new(any), &name, new(any), new(any), new(any), new(any), &hidden); err != nil {
			return err
		}
		if hidden != 0 {
			return fmt.Errorf("column %q of the Activity table is computed", name)
		}
	}
	return rows.Err()
}

// readActivities streams a record per row of the Activity table; size is that of the
// database file, and src its name in the records. SELECT * and a by-name column map
// keep it robust to Windows-version schema drift.
func readActivities(db *sql.DB, size int64, src string, emit func(*record) error) (int, error) {
	if err := checkActivity(db); err != nil {
		return 0, err
	}
	rows, err := db.Query("SELECT * FROM main.Activity NOT INDEXED")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return 0, err
	}
	n := 0
	left := 2 * size // text that is stored as UTF-16 grows
	for rows.Next() {
		vals := make([]interface{}, len(cols))
		ptrs := make([]interface{}, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return n, err
		}
		left -= 4 // what a row takes at least
		m := make(map[string]interface{}, len(cols))
		for i, c := range cols {
			m[c] = vals[i]
			switch v := vals[i].(type) {
			case string:
				left -= int64(len(v))
			case []byte:
				left -= int64(len(v))
			}
		}
		if left < 0 {
			// pages that lead to the same ones again, over and over
			return n, errors.New("the database is damaged: it has more in its rows than in its file")
		}
		if err := emit(activity(m, src)); err != nil {
			return n, err
		}
		n++
	}
	return n, rows.Err()
}

// activity makes the record of one row, by the names of its columns.
func activity(m map[string]interface{}, src string) *record {
	payload := asString(m["Payload"])
	display, content := fromPayload(payload)
	atype, _ := asInt(m["ActivityType"])
	local, _ := asInt(m["IsLocalOnly"])
	etag, _ := asInt(m["ETag"])
	return &record{
		SourceFile:       src,
		Id:               guid(m["Id"]),
		Executable:       execFromAppId(asString(m["AppId"])),
		DisplayText:      display,
		ContentInfo:      content,
		ActivityType:     atype,
		StartTime:        unixTS(m["StartTime"]),
		EndTime:          unixTS(m["EndTime"]),
		Duration:         durationOf(m["StartTime"], m["EndTime"]),
		LastModified:     unixTS(m["LastModifiedTime"]),
		ExpirationTime:   unixTS(m["ExpirationTime"]),
		IsLocalOnly:      local,
		PlatformDevice:   asString(m["PlatformDeviceId"]),
		PackageIdHash:    asString(m["PackageIdHash"]),
		ETag:             etag,
		Payload:          payload,
		ClipboardPayload: asString(m["ClipboardPayload"]),
	}
}

const sqliteMagic = "SQLite format 3\x00"

func looksLikeSQLite(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [16]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	return string(hdr[:]) == sqliteMagic
}

// hasActivityTable reports whether the SQLite DB at path is an ActivitiesCache.db
// (carries an "Activity" table). A -d scan uses it to positively identify Timeline
// DBs and skip unrelated SQLite databases silently. Opens read-only+immutable so
// it neither copies the file nor needs a work dir.
func hasActivityTable(path string) bool {
	if err := checkFile(path); err != nil {
		fmt.Fprintf(os.Stderr, "gowxt: skipping %s: %v\n", path, err)
		return false
	}
	db, err := sql.Open("sqlite", fileURI(path, readOnly))
	if err != nil {
		return false
	}
	defer db.Close()
	var name string
	err = db.QueryRow(
		"SELECT name FROM sqlite_master WHERE type='table' AND name='Activity' LIMIT 1",
	).Scan(&name)
	return err == nil && name == "Activity"
}

func collectInputs(file, dir string) ([]string, error) {
	if file != "" {
		return []string{file}, nil
	}
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			fmt.Fprintf(os.Stderr, "gowxt: skipping unreadable %s: %v\n", p, err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func openOut(dir, name, defName string) (io.WriteCloser, error) {
	if dir == "" {
		return os.Stdout, nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if name == "" {
		name = defName
	}
	return os.Create(filepath.Join(dir, name))
}

// Tool binds this parser to the shared batch runtime.
var Tool = batch.Tool{
	Name:     "gowxt",
	Formats:  []string{"json", "csv"},
	Discover: batchDiscover,
	Process:  batchProcess,
	Stamp:    origin.Hook,
}

// batchDiscover walks the input tree and keeps every SQLite database that
// carries an Activity table — the same selection -d applies.
func batchDiscover(cfg *batch.Config) ([]string, error) {
	files, err := collectInputs("", cfg.InputDir)
	if err != nil {
		return nil, err
	}
	var items []string
	for _, p := range files {
		if looksLikeSQLite(p) && contain.Keep(func() bool { return hasActivityTable(p) }) {
			items = append(items, p)
		}
	}
	return items, nil
}

// batchProcess dumps one database's Activity table into its record file,
// working from a copy in the work dir.
func batchProcess(cfg *batch.Config, item, _ string, w io.Writer) (int, error) {
	var emit func(*record) error
	flush := func() error { return nil }
	if cfg.Format == "csv" {
		cw := csv.NewWriter(w)
		if err := cw.Write(csvHeader); err != nil {
			return 0, err
		}
		emit = func(r *record) error { return cw.Write(r.csvRow()) }
		flush = func() error { cw.Flush(); return cw.Error() }
	} else {
		st := cfg.Stamp()
		enc := json.NewEncoder(w)
		emit = func(r *record) error { r.Set(st); return enc.Encode(r) }
	}
	n, err := parseDB(item, cfg.WorkDir, emit)
	if err != nil {
		return n, err
	}
	return n, flush()
}

func Main(version, contractYML string) {
	batch.Entry(Tool, batch.Options{Version: version, Contract: contractYML})
	var (
		file    = flag.String("f", "", "single ActivitiesCache.db to parse")
		dir     = flag.String("d", "", "directory to scan recursively for ActivitiesCache.db")
		jsonDir = flag.String("json", "", "directory to write JSONL output to (default: stdout)")
		jsonF   = flag.String("jsonf", "", "JSONL file name (default: Activity_WxTCmd_Output.jsonl)")
		csvDir  = flag.String("csv", "", "directory to write CSV output to instead of JSONL")
		csvF    = flag.String("csvf", "", "CSV file name (default: Activity_WxTCmd_Output.csv)")
		workDir = flag.String("work-dir", os.TempDir(), "writable dir for the SQLite working copy")
		quiet   = flag.Bool("q", false, "suppress per-file progress on stderr")
	)
	flag.Parse()

	if (*file == "") == (*dir == "") {
		fmt.Fprintln(os.Stderr, "gowxt: exactly one of -f <db> or -d <dir> is required")
		flag.Usage()
		os.Exit(1)
	}

	dirMode := *dir != ""
	inputs, err := collectInputs(*file, *dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gowxt: %v\n", err)
		os.Exit(1)
	}
	if len(inputs) == 0 {
		fmt.Fprintln(os.Stderr, "gowxt: no files found")
		os.Exit(1)
	}

	var w io.WriteCloser
	var cw *csv.Writer
	var enc *json.Encoder
	if *csvDir != "" {
		w, err = openOut(*csvDir, *csvF, "Activity_WxTCmd_Output.csv")
	} else {
		w, err = openOut(*jsonDir, *jsonF, "Activity_WxTCmd_Output.jsonl")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "gowxt: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		if w != os.Stdout {
			w.Close()
		}
	}()
	if *csvDir != "" {
		cw = csv.NewWriter(w)
		if err := cw.Write(csvHeader); err != nil {
			fmt.Fprintf(os.Stderr, "gowxt: write: %v\n", err)
			os.Exit(1)
		}
	} else {
		enc = json.NewEncoder(w)
	}
	emit := func(r *record) error {
		if cw != nil {
			return cw.Write(r.csvRow())
		}
		return enc.Encode(r)
	}

	failed, parsed, activities := 0, 0, 0
	for _, p := range inputs {
		if dirMode {
			if !looksLikeSQLite(p) {
				continue // -d: skip non-SQLite files by header
			}
			if !hasActivityTable(p) {
				continue // -d: skip SQLite DBs that aren't ActivitiesCache, silently
			}
		}
		n, err := parseDB(p, *workDir, emit)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "gowxt: FAILED %s: %v\n", p, err)
			continue
		}
		parsed++
		activities += n
		if !*quiet {
			fmt.Fprintf(os.Stderr, "gowxt: parsed %s (%d activities)\n", p, n)
		}
	}
	if cw != nil {
		cw.Flush()
		if err := cw.Error(); err != nil {
			fmt.Fprintf(os.Stderr, "gowxt: write: %v\n", err)
			os.Exit(1)
		}
	}
	if dirMode && parsed == 0 && failed == 0 {
		fmt.Fprintf(os.Stderr, "gowxt: no ActivitiesCache.db found under %s\n", *dir)
		os.Exit(1)
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "gowxt: %d activities across %d database(s)\n", activities, parsed)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "gowxt: %d database(s) failed\n", failed)
		os.Exit(2)
	}
}
