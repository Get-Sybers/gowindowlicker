// goappcompat — Linux-native Windows AppCompatCache (ShimCache) parser for the
// DX_DFIR pipeline.
//
// Reads the AppCompatCache value from a SYSTEM registry hive with
// Velociraptor's regparser (and its appcompatcache subpackage) and emits one record per shimcache entry —
// the execution-candidate path and its $STANDARD_INFORMATION last-modified time —
// as CSV or JSONL. It runs on Linux with no .NET, no shell and no libc,
// matching the get-sybers hardening contract of the other GoDFIR tools.
//
// Columns: ControlSet, CacheEntryPosition, Path, LastModifiedTimeUTC,
// SourceFile. Executed/Duplicate state columns are NOT emitted — regparser's shimcache parser does not expose the
// insertion-flag/dedup state, and a guessed value would be worse than an
// omitted one (never faked). LastModifiedTimeUTC is always present (RFC3339 UTC,
// or "" when the entry carries no timestamp) so the JSONL schema is stable
// across records.
//
// Dirty-hive .LOG replay: registry writes are journalled to SYSTEM.LOG1/.LOG2
// and may not yet be committed to the hive. When those sibling logs are present,
// the hive is recovered (regparser.RecoverHive applies the dirty pages) into a
// writable --work-dir and the RECOVERED copy is parsed; when they are absent, or
// replay cannot run (no logs, unwritable work dir, recovery error), the
// committed hive is parsed with a one-line note — replay never hard-fails.
//
// The regparser appcompatcache parser targets the Win8.1/Win10+ shimcache
// layout (the format on any modern image); a pre-Win8.1 hive whose cache uses
// an older layout yields no entries rather than a mis-parse.
//
// With no arguments the binary runs the container-framework batch mode (the shared
// batch package): it reads GOAPPCOMPAT_INPUT_DIR / GOAPPCOMPAT_OUT_DIR /
// GOAPPCOMPAT_FORCE / GOAPPCOMPAT_FORMAT, content-detects every SYSTEM hive
// with an AppCompatCache under the input tree, writes one output folder per
// hive and prints one JSON summary line. The argv flags below are the debug
// pass-through.
//
// argv exit codes: 0 = parsed; 1 = usage or fatal error; 2 = at least one hive
// failed (failures listed on stderr, the rest still emitted). Batch mode uses
// the uniform 0/1/2/3 table.
package appcompat

import (
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"www.velocidex.com/golang/regparser"
	"www.velocidex.com/golang/regparser/appcompatcache"

	batch "github.com/Get-Sybers/gopinfo/framework"
	"github.com/Get-Sybers/gopinfo/tstamp"
	"github.com/Get-Sybers/gowindowlicker/internal/contain"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
	"github.com/Get-Sybers/gowindowlicker/origin"
)

type record struct {
	ControlSet          int    `json:"ControlSet"`
	CacheEntryPosition  int    `json:"CacheEntryPosition"`
	Path                string `json:"Path"`
	LastModifiedTimeUTC string `json:"LastModifiedTimeUTC"`
	SourceFile          string `json:"SourceFile"`
	origin.Identity
}

var csvHeader = []string{"ControlSet", "CacheEntryPosition", "Path", "LastModifiedTimeUTC", "SourceFile"}

func (r *record) csvRow() []string {
	return []string{
		strconv.Itoa(r.ControlSet), strconv.Itoa(r.CacheEntryPosition),
		r.Path, r.LastModifiedTimeUTC, r.SourceFile,
	}
}

// errNoAppCompatCache marks a valid registry hive that simply carries no
// AppCompatCache value (SOFTWARE, NTUSER, ... rather than SYSTEM). Under -d such
// a hive is skipped silently; a genuine parse error (a corrupt regf) is not.
var errNoAppCompatCache = errors.New("no AppCompatCache value (not a SYSTEM hive)")

const regfMagic = "regf"

// looksLikeHive peeks the "regf" hive signature so -d picks registry hives out
// of a tree by content (a SYSTEM hive has no "$" so Plaso does not rename it,
// but content-detection keeps -d robust and consistent with the other tools).
func looksLikeHive(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return false
	}
	return string(hdr[:]) == regfMagic
}

// currentControlSet reads HKLM\SYSTEM\Select\Current; defaults to 1 when absent.
func currentControlSet(h *hive.Hive) int {
	sel := h.Key("Select")
	if sel != nil {
		for _, v := range sel.Values() {
			if v.Name == "Current" {
				if d := v.Data(); d.Uint64 > 0 {
					return int(d.Uint64)
				}
			}
		}
	}
	return 1
}

// appCompatCacheData returns the AppCompatCache REG_BINARY value of the given
// control set, or nil if the key/value is absent.
func appCompatCacheData(h *hive.Hive, cs int) *regparser.ValueData {
	node := h.Key(fmt.Sprintf("ControlSet%03d\\Control\\Session Manager\\AppCompatCache", cs))
	if node == nil {
		return nil
	}
	for _, v := range node.Values() {
		if v.Name == "AppCompatCache" {
			return v.Data()
		}
	}
	return nil
}

// soundEntries cuts a cache value off before the first entry that is not all
// there: one without room for its fixed fields, or with a path longer than the
// entry. regparser would take both at their word, and entries of 14 bytes that
// each claim a path of 64 KB make gigabytes out of a small value.
func soundEntries(data []byte) []byte {
	const fixed = 14 // bytes of an entry before its path
	u32 := func(off int) int { return int(binary.LittleEndian.Uint32(data[off:])) }
	if len(data) < 4 {
		return data
	}
	off := u32(0) // the size of the header
	if off == 0 {
		off = 0x80
	}
	for off+4 <= len(data) && (u32(off) == 0x73743030 || u32(off) == 0x73743031) { // "00ts", "10ts"
		if off+fixed > len(data) || 2+int(binary.LittleEndian.Uint16(data[off+12:])) > u32(off+8) {
			return data[:off]
		}
		off += 12 + u32(off+8)
	}
	return data
}

// parseCache reads the shimcache of a SYSTEM hive; sourcePath is the ORIGINAL
// committed-hive path recorded in the SourceFile column (even when the recovered
// copy is what was parsed).
func parseCache(h *hive.Hive, sourcePath string) ([]*record, error) {
	cs := currentControlSet(h)
	value := appCompatCacheData(h, cs)
	if value == nil {
		return nil, errNoAppCompatCache
	}
	if len(value.Data) == 0 && value.Error != nil {
		return nil, fmt.Errorf("AppCompatCache: %w", value.Error)
	}
	return cacheRecords(value.Data, cs, sourcePath), nil
}

// cacheRecords makes a record of every entry in the data of a cache value.
func cacheRecords(data []byte, cs int, sourcePath string) []*record {
	entries := appcompatcache.ParseValueData(soundEntries(data))
	out := make([]*record, 0, len(entries))
	for i, e := range entries {
		out = append(out, &record{
			ControlSet:         cs,
			CacheEntryPosition: i,
			Path:               e.Name,
			// not e.Time, which is 1970 for an entry without a timestamp
			LastModifiedTimeUTC: tstamp.RFC3339Nano(time.Unix(int64(e.Epoch), 0)),
			SourceFile:          sourcePath,
		})
	}
	return out
}

// parseHive parses the hive at path. If SYSTEM.LOG1/.LOG2 sit alongside it, the
// dirty pages are replayed into a copy under workDir and that is parsed;
// otherwise (or on any replay problem) the committed hive is, with a one-line
// note. Never hard-fails on replay.
func parseHive(path, workDir string, quiet bool) ([]*record, error) {
	h, err := hive.OpenFile(path, workDir, true)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	if h.Replayed && !quiet {
		fmt.Fprintf(os.Stderr, "goappcompat: replayed transaction logs for %s\n", path)
	}
	recs, err := parseCache(h, path)
	h.Warn("goappcompat", path)
	return recs, err
}

type emitter struct {
	enc *json.Encoder
	cw  *csv.Writer
	st  origin.Stamp // the evidence-asset identity branded onto JSONL rows
}

func (e *emitter) emit(r *record) error {
	if e.cw != nil {
		return e.cw.Write(r.csvRow())
	}
	r.Set(e.st)
	return e.enc.Encode(r)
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
			fmt.Fprintf(os.Stderr, "goappcompat: skipping unreadable %s: %v\n", p, err)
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
	Name:     "goappcompat",
	Formats:  []string{"json", "csv"},
	Discover: batchDiscover,
	Process:  batchProcess,
	Stamp:    origin.Hook,
}

// hasAppCompatCache opens the committed hive and reports whether its current
// control set carries an AppCompatCache value, so batch discovery picks the
// SYSTEM hive out of a tree by content rather than by name.
func hasAppCompatCache(p string) bool {
	h, err := hive.OpenFile(p, "", false)
	if err != nil {
		return false
	}
	defer h.Close()
	return appCompatCacheData(h, currentControlSet(h)) != nil
}

// batchDiscover walks the input tree and keeps every regf hive that holds an
// AppCompatCache value.
func batchDiscover(cfg *batch.Config) ([]string, error) {
	files, err := collectInputs("", cfg.InputDir)
	if err != nil {
		return nil, err
	}
	var items []string
	for _, p := range files {
		if looksLikeHive(p) && contain.Keep(func() bool { return hasAppCompatCache(p) }) {
			items = append(items, p)
		}
	}
	return items, nil
}

// batchEmitter builds the record emitter over w for the configured format:
// JSONL, or CSV with its header row. The returned flush commits buffered CSV.
func batchEmitter(w io.Writer, format string) (*emitter, func() error, error) {
	if format == "csv" {
		cw := csv.NewWriter(w)
		if err := cw.Write(csvHeader); err != nil {
			return nil, nil, err
		}
		return &emitter{cw: cw}, func() error { cw.Flush(); return cw.Error() }, nil
	}
	return &emitter{enc: json.NewEncoder(w)}, func() error { return nil }, nil
}

// batchProcess parses one SYSTEM hive (replaying sibling .LOG1/.LOG2 into the
// work dir) into its record file.
func batchProcess(cfg *batch.Config, item, _ string, w io.Writer) (int, error) {
	e, flush, err := batchEmitter(w, cfg.Format)
	if err != nil {
		return 0, err
	}
	e.st = cfg.Stamp()
	recs, err := parseHive(item, cfg.WorkDir, cfg.Quiet())
	if err != nil {
		return 0, err
	}
	for _, r := range recs {
		if err := e.emit(r); err != nil {
			return 0, err
		}
	}
	return len(recs), flush()
}

func Main(version, contractYML string) {
	batch.Entry(Tool, batch.Options{Version: version, Contract: contractYML})
	var (
		file    = flag.String("f", "", "single SYSTEM hive to parse")
		dir     = flag.String("d", "", "directory to scan recursively for SYSTEM hives (by regf signature)")
		jsonDir = flag.String("json", "", "directory to write JSONL output to (default: stdout)")
		jsonF   = flag.String("jsonf", "", "JSONL file name (default: AppCompatCacheParser_Output.jsonl)")
		csvDir  = flag.String("csv", "", "directory to write CSV output to instead of JSONL")
		csvF    = flag.String("csvf", "", "CSV file name (default: AppCompatCacheParser_Output.csv)")
		workDir = flag.String("work-dir", os.TempDir(), "writable dir for dirty-hive .LOG replay (the recovered copy is written here and deleted after)")
		quiet   = flag.Bool("q", false, "suppress per-file progress on stderr")
	)
	flag.Parse()

	if (*file == "") == (*dir == "") {
		fmt.Fprintln(os.Stderr, "goappcompat: exactly one of -f <hive> or -d <dir> is required")
		flag.Usage()
		os.Exit(1)
	}

	dirMode := *dir != ""
	inputs, err := collectInputs(*file, *dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "goappcompat: %v\n", err)
		os.Exit(1)
	}
	if len(inputs) == 0 {
		fmt.Fprintln(os.Stderr, "goappcompat: no files found")
		os.Exit(1)
	}

	var w io.WriteCloser
	e := &emitter{}
	if *csvDir != "" {
		w, err = openOut(*csvDir, *csvF, "AppCompatCacheParser_Output.csv")
	} else {
		w, err = openOut(*jsonDir, *jsonF, "AppCompatCacheParser_Output.jsonl")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "goappcompat: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		if w != os.Stdout {
			w.Close()
		}
	}()
	if *csvDir != "" {
		e.cw = csv.NewWriter(w)
		if err := e.cw.Write(csvHeader); err != nil {
			fmt.Fprintf(os.Stderr, "goappcompat: write: %v\n", err)
			os.Exit(1)
		}
	} else {
		e.enc = json.NewEncoder(w)
	}

	failed, parsed, entries := 0, 0, 0
	for _, p := range inputs {
		if dirMode && !looksLikeHive(p) {
			continue // -d: pick registry hives out of the tree by their regf signature
		}
		recs, err := parseHive(p, *workDir, *quiet)
		if err != nil {
			// under -d, a regf hive that simply is not SYSTEM (SOFTWARE, NTUSER,
			// ...) has no AppCompatCache — skip it silently; a genuine parse
			// error on a hive (a corrupt regf) is still counted and reported.
			if dirMode && errors.Is(err, errNoAppCompatCache) {
				continue
			}
			failed++
			fmt.Fprintf(os.Stderr, "goappcompat: FAILED %s: %v\n", p, err)
			continue
		}
		for _, r := range recs {
			if err := e.emit(r); err != nil {
				fmt.Fprintf(os.Stderr, "goappcompat: write: %v\n", err)
				os.Exit(1)
			}
		}
		parsed++
		entries += len(recs)
		if !*quiet {
			fmt.Fprintf(os.Stderr, "goappcompat: parsed %s (%d entries)\n", p, len(recs))
		}
	}
	if e.cw != nil {
		e.cw.Flush()
		if err := e.cw.Error(); err != nil {
			fmt.Fprintf(os.Stderr, "goappcompat: write: %v\n", err)
			os.Exit(1)
		}
	}
	if dirMode && parsed == 0 && failed == 0 {
		fmt.Fprintf(os.Stderr, "goappcompat: no SYSTEM hive with an AppCompatCache found under %s\n", *dir)
		os.Exit(1)
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "goappcompat: %d entries across %d hive(s)\n", entries, parsed)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "goappcompat: %d hive(s) failed to parse\n", failed)
		os.Exit(2)
	}
}
