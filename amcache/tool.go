// goamcache — Linux-native Windows Amcache parser for the DX_DFIR pipeline.
//
// Parses an Amcache.hve registry hive with Velociraptor's regparser and emits
// one record per program-execution file entry — the key's last-write time,
// ProgramId, the SHA-1, full path, name, publisher/product/version, size — as
// CSV or JSONL. It runs on Linux with no
// .NET, no shell and no libc, matching
// the get-sybers hardening contract of the other GoDFIR tools.
//
// Source key: `Root\InventoryApplicationFile` (the modern Win8+ inventory). The
// SHA-1 in Amcache (`FileId`) is a 44-char string with a "0000" prefix — it is
// stripped to the bare 40-hex hash, exactly as byakugan's plaso amcache map does.
//
// Dirty-hive .LOG1/.LOG2 transaction logs ARE replayed (regparser.RecoverHive)
// when they sit beside the hive. Replay writes
// a recovered copy under --work-dir (default $TMPDIR), which must be writable —
// the container rootfs is read-only, so the pipeline mounts a tmpfs there. If the
// logs are absent, or replay fails, or the work dir is not writable, it falls
// back to the committed hive with a one-line stderr note (never a hard fail).
// Timestamps are RFC3339 (UTC), empty when absent.
//
// With no arguments the binary runs the container-framework batch mode (the shared
// batch package): it reads GOAMCACHE_INPUT_DIR / GOAMCACHE_OUT_DIR / GOAMCACHE_FORCE /
// GOAMCACHE_FORMAT, content-detects every Amcache hive under the input tree,
// writes one output folder per hive and prints one JSON summary line. The argv
// flags below are the debug pass-through.
//
// argv exit codes: 0 = every hive parsed; 1 = usage or fatal error; 2 = at
// least one file failed to parse (failures listed on stderr, the rest still
// emitted). Batch mode uses the uniform 0/1/2/3 table.
package amcache

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"www.velocidex.com/golang/regparser"

	batch "github.com/Get-Sybers/gopinfo/framework"
	"github.com/Get-Sybers/gopinfo/tstamp"
	"github.com/Get-Sybers/gowindowlicker/internal/contain"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
	"github.com/Get-Sybers/gowindowlicker/origin"
)

// record carries the emitted file-entry columns (the subset
// the InventoryApplicationFile key supplies).
type record struct {
	FileKeyLastWriteTimestamp string `json:"FileKeyLastWriteTimestamp,omitempty"`
	ProgramId                 string `json:"ProgramId,omitempty"`
	SHA1                      string `json:"SHA1,omitempty"`
	FullPath                  string `json:"FullPath,omitempty"`
	Name                      string `json:"Name,omitempty"`
	FileExtension             string `json:"FileExtension,omitempty"`
	Publisher                 string `json:"Publisher,omitempty"`
	ProductName               string `json:"ProductName,omitempty"`
	Version                   string `json:"Version,omitempty"`
	ProductVersion            string `json:"ProductVersion,omitempty"`
	BinFileVersion            string `json:"BinFileVersion,omitempty"`
	BinaryType                string `json:"BinaryType,omitempty"`
	LinkDate                  string `json:"LinkDate,omitempty"`
	Size                      int64  `json:"Size"`
	origin.Identity
}

var csvHeader = []string{
	"FileKeyLastWriteTimestamp", "ProgramId", "SHA1", "FullPath", "Name", "FileExtension",
	"Publisher", "ProductName", "Version", "ProductVersion", "BinFileVersion", "BinaryType",
	"LinkDate", "Size",
}

func (r *record) csvRow() []string {
	return []string{
		r.FileKeyLastWriteTimestamp, r.ProgramId, r.SHA1, r.FullPath, r.Name, r.FileExtension,
		r.Publisher, r.ProductName, r.Version, r.ProductVersion, r.BinFileVersion, r.BinaryType,
		r.LinkDate, strconv.FormatInt(r.Size, 10),
	}
}

// valueMap indexes a key's values by lower-cased name for easy lookup.
func valueMap(node *hive.Key) map[string]*regparser.ValueData {
	m := map[string]*regparser.ValueData{}
	for _, v := range node.Values() {
		m[strings.ToLower(v.Name)] = v.Data()
	}
	return m
}

func vstr(m map[string]*regparser.ValueData, key string) string {
	if d := m[strings.ToLower(key)]; d != nil {
		return strings.TrimRight(d.String, "\x00")
	}
	return ""
}

func vint(m map[string]*regparser.ValueData, key string) int64 {
	if d := m[strings.ToLower(key)]; d != nil {
		return int64(d.Uint64)
	}
	return 0
}

// stripSHA1 drops Amcache's "0000" FileId prefix, yielding the bare 40-hex hash.
func stripSHA1(fileID string) string {
	s := strings.TrimSpace(fileID)
	if len(s) == 44 && strings.HasPrefix(s, "0000") {
		return s[4:]
	}
	return s
}

const amcacheKey = `Root\InventoryApplicationFile`

func entryToRecord(sub *hive.Key) *record {
	m := valueMap(sub)
	name := vstr(m, "Name")
	full := vstr(m, "LowerCaseLongPath")
	ext := vstr(m, "FileExtension")
	if ext == "" {
		base := name
		if base == "" {
			base = full
		}
		ext = strings.ToLower(filepath.Ext(base))
	}
	return &record{
		FileKeyLastWriteTimestamp: tstamp.RFC3339Nano(sub.LastWrite),
		ProgramId:                 vstr(m, "ProgramId"),
		SHA1:                      stripSHA1(vstr(m, "FileId")),
		FullPath:                  full,
		Name:                      name,
		FileExtension:             ext,
		Publisher:                 vstr(m, "Publisher"),
		ProductName:               vstr(m, "ProductName"),
		Version:                   vstr(m, "Version"),
		ProductVersion:            vstr(m, "ProductVersion"),
		BinFileVersion:            vstr(m, "BinFileVersion"),
		BinaryType:                vstr(m, "BinaryType"),
		LinkDate:                  vstr(m, "LinkDate"),
		Size:                      vint(m, "Size"),
	}
}

// emitter writes one record, JSONL or CSV.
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

// parseHive emits one record per InventoryApplicationFile entry in the hive at
// `p`. `found` is true only when the hive actually holds the Amcache key — a
// plain SYSTEM/SOFTWARE regf hive returns (0, false, ...) so callers don't count
// it as an Amcache source. Sibling .LOG1/.LOG2 are replayed into a copy under
// workDir; `note` says whether that is what was read.
func parseHive(p, workDir string, e *emitter) (n int, found bool, note string, err error) {
	h, err := hive.OpenFile(p, workDir, true)
	if err != nil {
		return 0, false, "", err
	}
	defer h.Close()
	switch {
	case h.Replayed:
		note = "recovered via .LOG replay"
	case h.ReplayErr != nil:
		note = fmt.Sprintf("committed (.LOG replay failed: %v)", h.ReplayErr)
	default:
		note = "committed (no .LOG files)"
	}
	n, found, err = parseEntries(h, e)
	h.Warn("goamcache", p)
	return n, found, note, err
}

// parseEntries emits one record per InventoryApplicationFile entry of h; found
// is false when h has no such key.
func parseEntries(h *hive.Hive, e *emitter) (n int, found bool, err error) {
	root := h.Key(amcacheKey)
	if root == nil {
		return 0, false, nil // a regf hive, but not an Amcache hive
	}
	for _, sub := range root.Subkeys() {
		if err := e.emit(entryToRecord(sub)); err != nil {
			return n, true, err
		}
		n++
	}
	return n, true, nil
}

const hiveMagic = "regf"

// looksLikeHive peeks the "regf" registry-hive signature so -d can find the hive
// by content. (Amcache.hve has no "$", so Plaso does not rename it — but content
// detection is robust regardless.)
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
	return string(hdr[:]) == hiveMagic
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
			fmt.Fprintf(os.Stderr, "goamcache: skipping unreadable %s: %v\n", p, err)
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
	Name:     "goamcache",
	Formats:  []string{"json", "csv"},
	Discover: batchDiscover,
	Process:  batchProcess,
	Stamp:    origin.Hook,
}

// isAmcacheHive opens the committed hive and reports whether it carries the
// Root\InventoryApplicationFile key, so batch discovery picks the Amcache hive
// out of a tree by content rather than by name.
func isAmcacheHive(p string) bool {
	h, err := hive.OpenFile(p, "", false)
	if err != nil {
		return false
	}
	defer h.Close()
	return h.Key(amcacheKey) != nil
}

// batchDiscover walks the input tree and keeps every regf hive that holds the
// Amcache inventory key.
func batchDiscover(cfg *batch.Config) ([]string, error) {
	files, err := collectInputs("", cfg.InputDir)
	if err != nil {
		return nil, err
	}
	var items []string
	for _, p := range files {
		if looksLikeHive(p) && contain.Keep(func() bool { return isAmcacheHive(p) }) {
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

// batchProcess parses one Amcache hive (replaying sibling .LOG1/.LOG2 into the
// work dir) into its record file.
func batchProcess(cfg *batch.Config, item, _ string, w io.Writer) (int, error) {
	e, flush, err := batchEmitter(w, cfg.Format)
	if err != nil {
		return 0, err
	}
	e.st = cfg.Stamp()
	n, found, note, err := parseHive(item, cfg.WorkDir, e)
	if err != nil {
		return n, err
	}
	if !found {
		return 0, fmt.Errorf("no %s key (not an Amcache hive)", amcacheKey)
	}
	cfg.Logf(batch.LogDebug, "%s: %s", item, note)
	return n, flush()
}

func Main(version, contractYML string) {
	batch.Entry(Tool, batch.Options{Version: version, Contract: contractYML})
	var (
		file    = flag.String("f", "", "single Amcache.hve to parse")
		dir     = flag.String("d", "", "directory to scan recursively for a hive (by regf signature)")
		jsonDir = flag.String("json", "", "directory to write JSONL output to (default: stdout)")
		jsonF   = flag.String("jsonf", "", "JSONL file name (default: Amcache_Output.jsonl)")
		csvDir  = flag.String("csv", "", "directory to write CSV output to instead of JSONL")
		csvF    = flag.String("csvf", "", "CSV file name (default: Amcache_Output.csv)")
		workDir = flag.String("work-dir", os.TempDir(), "writable dir for the recovered hive when replaying .LOG files")
		_       = flag.Bool("i", false, "include file entries (accepted for AmcacheParser compatibility; file entries are always emitted)")
		quiet   = flag.Bool("q", false, "suppress per-file progress on stderr")
	)
	flag.Parse()

	if (*file == "") == (*dir == "") {
		fmt.Fprintln(os.Stderr, "goamcache: exactly one of -f <file> or -d <dir> is required")
		flag.Usage()
		os.Exit(1)
	}

	// The replay writes its copy to --work-dir, a writable mount (the container
	// rootfs is read-only). Best-effort: if the dir can't be made, replay will
	// just fail and fall back to the committed hive.
	if err := os.MkdirAll(*workDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "goamcache: work dir %s not usable (%v); .LOG replay will fall back to committed hives\n", *workDir, err)
	}

	dirMode := *dir != ""
	inputs, err := collectInputs(*file, *dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "goamcache: %v\n", err)
		os.Exit(1)
	}
	if len(inputs) == 0 {
		fmt.Fprintln(os.Stderr, "goamcache: no files found")
		os.Exit(1)
	}

	var w io.WriteCloser
	e := &emitter{}
	if *csvDir != "" {
		w, err = openOut(*csvDir, *csvF, "Amcache_Output.csv")
	} else {
		w, err = openOut(*jsonDir, *jsonF, "Amcache_Output.jsonl")
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "goamcache: %v\n", err)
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
			fmt.Fprintf(os.Stderr, "goamcache: write: %v\n", err)
			os.Exit(1)
		}
	} else {
		e.enc = json.NewEncoder(w)
	}

	failed, sources, entries := 0, 0, 0
	for _, p := range inputs {
		if dirMode && !looksLikeHive(p) {
			continue // -d: pick registry hives out of the tree by their regf signature
		}
		n, found, note, err := parseHive(p, *workDir, e)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "goamcache: FAILED %s: %v\n", p, err)
			continue
		}
		if !found {
			// a regf hive without the Amcache key (SYSTEM/SOFTWARE, wrong hive):
			// not an Amcache source — never counted or logged as "parsed"
			if !dirMode && !*quiet {
				fmt.Fprintf(os.Stderr, "goamcache: %s has no %s key (not an Amcache hive)\n", p, amcacheKey)
			}
			continue
		}
		sources++
		entries += n
		if !*quiet {
			fmt.Fprintf(os.Stderr, "goamcache: parsed %s (%d entries, %s)\n", p, n, note)
		}
	}
	if e.cw != nil {
		e.cw.Flush()
		if err := e.cw.Error(); err != nil {
			fmt.Fprintf(os.Stderr, "goamcache: write: %v\n", err)
			os.Exit(1)
		}
	}
	if dirMode && sources == 0 && failed == 0 {
		fmt.Fprintf(os.Stderr, "goamcache: no Amcache hive found under %s\n", *dir)
		os.Exit(1)
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "goamcache: %d entries across %d Amcache hive(s)\n", entries, sources)
	}
	// A run that scanned input but emitted nothing is not a silent success:
	// exit non-zero so an empty result (a non-Amcache -f target, or hives that
	// yielded no entries) is caught rather than passing as done.
	if entries == 0 && failed == 0 {
		fmt.Fprintln(os.Stderr, "goamcache: no Amcache records emitted")
		os.Exit(1)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "goamcache: %d file(s) failed to parse\n", failed)
		os.Exit(2)
	}
}
