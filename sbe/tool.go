// gosbe — Linux-native Windows ShellBags parser for the DX_DFIR pipeline.
//
// Walks the BagMRU shellbag tree in NTUSER.DAT / UsrClass.dat with
// Velociraptor's regparser and
// emits one record per shellbag (the folder a user browsed in Explorer), with
// the reconstructed AbsolutePath. Runs on Linux with no .NET, no shell, no libc.
//
// Dirty-hive .LOG1/.LOG2 transaction logs ARE replayed (regparser.RecoverHive)
// unless --nl; the recovered copy is written under --work-dir
// (a writable tmpfs, the rootfs being read-only).
//
// SHELL-ITEM DECODING (never faked): gosbe decodes the common shell-item types —
// 0x1F root/GUID folders (mapped to known-folder names), 0x2F volumes (drive
// letters), and 0x30-0x3F file/directory entries (the ANSI short name, plus the
// BEEF0004 extension block's Unicode long name when present). Other item types
// (property/delegate 0x00, network 0x40-0x4F, URI 0x61, …) are emitted with
// their ShellType and hex value but NO reconstructed name — never an invented
// path. AbsolutePath is the join of the decoded names from the BagMRU root.
//
// With no arguments the binary runs the container-framework batch mode (the shared
// batch package): it reads GOSBE_INPUT_DIR / GOSBE_OUT_DIR / GOSBE_FORCE /
// GOSBE_REPLAY, finds every NTUSER.DAT / UsrClass.dat hive under the input
// tree, writes one output folder per hive and prints one JSON summary line.
// The argv flags below are the debug pass-through.
//
// argv exit codes: 0 = ok; 1 = usage/fatal; 2 = at least one hive failed to
// parse. Batch mode uses the uniform 0/1/2/3 table.
package sbe

import (
	"bytes"
	"encoding/binary"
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
	"unicode/utf16"

	batch "github.com/Get-Sybers/gopinfo/framework"
	"github.com/Get-Sybers/gowindowlicker/internal/hive"
	"github.com/Get-Sybers/gowindowlicker/internal/wintext"
	"github.com/Get-Sybers/gowindowlicker/origin"
)

type record struct {
	HivePath      string `json:"HivePath"`
	BagPath       string `json:"BagPath"`  // the BagMRU registry key path
	Slot          int    `json:"Slot"`     // the numbered value index in the parent
	NodeSlot      int64  `json:"NodeSlot"` // links to Bags\<NodeSlot>
	MRUPosition   int    `json:"MRUPosition"`
	ShellType     string `json:"ShellType"` // hex of the shell-item type byte
	Value         string `json:"Value"`     // decoded item name ("" if not decoded)
	AbsolutePath  string `json:"AbsolutePath"`
	LastWriteTime string `json:"LastWriteTime"`
	origin.Identity
}

// knownFolders maps the common shell-item root GUIDs to a readable name.
var knownFolders = map[string]string{
	"20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
	"031e4825-7b94-4dc3-b131-e946b44c8dd5": "Users Libraries",
	"59031a47-3f72-44a7-89c5-5595fe6b30ee": "Users",
	"b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
	"374de290-123f-4565-9164-39c4925e467b": "Downloads",
	"1cf1260c-4dd0-4ebb-811f-33c572699fde": "Music",
	"a0953c92-50dc-43bf-be83-3742fed03c9c": "Videos",
	"33e28130-4e1e-4676-835a-98395c3bc3bb": "Pictures",
	"f42ee2d3-909f-4907-8871-4c22fc0bf756": "Documents",
	"679f85cb-0220-4080-b29b-5540cc05aab6": "Home",
}

// decodeGUID reads a little-endian mixed-endian registry GUID at b[0:16].
func decodeGUID(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		binary.LittleEndian.Uint32(b[0:4]), binary.LittleEndian.Uint16(b[4:6]),
		binary.LittleEndian.Uint16(b[6:8]), b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func cstr(b []byte) string {
	if i := indexZero(b); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func indexZero(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return -1
}

// beefLongName extracts the Unicode long name from a file-entry's BEEF0004
// extension block, or "" if it has none.
//
// The block grew with Windows, and the name moved: it begins at byte 20 in XP, 38
// in Vista, 42 in 7 and 8, and 46 since 8.1. The block itself says where, in the
// field at byte 16 (checked against real items of all four).
func beefLongName(item []byte) string {
	sig := bytes.Index(item, []byte{0x04, 0x00, 0xEF, 0xBE})
	if sig < 4 { // the signature is at block offset 4
		return ""
	}
	block := item[sig-4:]
	block = block[:min(len(block), int(binary.LittleEndian.Uint16(block)))]
	if len(block) < 18 {
		return ""
	}
	name := int(binary.LittleEndian.Uint16(block[16:]))
	if name < 20 || name >= len(block) {
		return ""
	}
	return utf16FromLE(block[name:])
}

func utf16FromLE(b []byte) string {
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i : i+2])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// decodeShellItem returns (name, shellTypeHex). name is "" when the type is not
// decoded (never invented).
func decodeShellItem(item []byte) (string, string) {
	if len(item) < 3 {
		return "", ""
	}
	t := item[2]
	th := fmt.Sprintf("0x%02X", t)
	switch {
	case t == 0x1F: // root / GUID folder
		if len(item) >= 20 {
			g := decodeGUID(item[4:20])
			if name, ok := knownFolders[g]; ok {
				return name, th
			}
			return "{" + g + "}", th
		}
	case t == 0x2F: // volume (drive)
		if len(item) > 3 {
			return strings.TrimRight(cstr(item[3:]), "\x00"), th
		}
	case t >= 0x30 && t <= 0x3F: // file / directory entry
		if long := beefLongName(item); long != "" {
			return long, th
		}
		if len(item) > 14 { // primary (short) name at offset 14: Unicode or ANSI
			if t&0x04 != 0 {
				return utf16FromLE(item[14:]), th
			}
			return cstr(item[14:]), th
		}
	}
	return "", th
}

// mruOrder reads MRUListEx: the slots of a bag, last used first.
func mruOrder(b []byte) map[int]int {
	order := map[int]int{}
	pos := 0
	for i := 0; i+4 <= len(b); i += 4 {
		slot := int(int32(binary.LittleEndian.Uint32(b[i : i+4])))
		if slot < 0 {
			break // 0xFFFFFFFF terminator
		}
		order[slot] = pos
		pos++
	}
	return order
}

// walkBag recurses a BagMRU node: each numbered value is a shell item; the
// same-numbered subkey is its child bag.
func walkBag(node *hive.Key, keyPath, parentPath, hivePath string, e *emitter) (int, error) {
	var order map[int]int
	var nodeSlot int64
	lw := wintext.Time(node.LastWrite, "2006-01-02 15:04:05.0000000")
	// index the numbered shell-item values
	items := map[int][]byte{}
	for _, v := range node.Values() {
		switch slot, ok := slotOf(v.Name); {
		case ok:
			if b := v.Data().Data; len(b) > 0 {
				items[slot] = b
			}
		case order == nil && strings.EqualFold(v.Name, "MRUListEx"):
			order = mruOrder(v.Data().Data)
		case strings.EqualFold(v.Name, "NodeSlot"):
			nodeSlot = int64(v.Data().Uint64)
		}
	}
	subByIdx := map[int]*hive.Key{}
	for _, sk := range node.Subkeys() {
		if slot, ok := slotOf(sk.Name); ok {
			subByIdx[slot] = sk
		}
	}
	slots := make([]int, 0, len(items))
	for i := range items {
		slots = append(slots, i)
	}
	sort.Ints(slots)
	n := 0
	for _, slot := range slots {
		name, th := decodeShellItem(items[slot])
		abs := parentPath
		if name != "" {
			if abs != "" {
				abs = strings.TrimRight(abs, "\\") + "\\" + name // avoid "C:\\Users"
			} else {
				abs = name
			}
		}
		mru := -1
		if p, ok := order[slot]; ok {
			mru = p
		}
		rec := &record{
			HivePath: hivePath, BagPath: keyPath, Slot: slot, NodeSlot: nodeSlot,
			MRUPosition: mru, ShellType: th, Value: name, AbsolutePath: abs,
			LastWriteTime: lw,
		}
		if err := e.emit(rec); err != nil {
			return n, err
		}
		n++
		if sub, ok := subByIdx[slot]; ok {
			sn, err := walkBag(sub, keyPath+"\\"+sub.Name, abs, hivePath, e)
			if err != nil {
				return n, err
			}
			n += sn
		}
	}
	return n, nil
}

// bagRoots are the BagMRU roots to try per hive (NtUser vs UsrClass layouts).
var bagRoots = []string{
	`Software\Microsoft\Windows\Shell\BagMRU`,
	`Software\Microsoft\Windows\ShellNoRoam\BagMRU`,
	`Local Settings\Software\Microsoft\Windows\Shell\BagMRU`,
	`Local Settings\Software\Microsoft\Windows\ShellNoRoam\BagMRU`,
}

// runHive walks the shellbags of the hive at hivePath, with its sibling
// .LOG1/.LOG2 replayed when replay is set. What damage or a failed replay leaves
// out is a fidelity warning, so it is surfaced even under -q; a successful
// recovery is routine progress, shown only when not quiet.
func runHive(hivePath, workDir string, replay, quiet bool, e *emitter) (int, error) {
	h, err := hive.OpenFile(hivePath, workDir, replay)
	if err != nil {
		return 0, err
	}
	defer h.Close()
	if h.Replayed && !quiet {
		fmt.Fprintf(os.Stderr, "gosbe: %s: recovered via .LOG replay\n", hivePath)
	}
	n, err := walkRoots(h, hivePath, e)
	h.Warn("gosbe", hivePath)
	return n, err
}

// walkRoots emits the shellbags below every BagMRU root that h has.
func walkRoots(h *hive.Hive, hivePath string, e *emitter) (int, error) {
	n := 0
	for _, root := range bagRoots {
		node := h.Key(root)
		if node == nil {
			continue
		}
		rn, err := walkBag(node, root, "", hivePath, e)
		if err != nil {
			return n, err
		}
		n += rn
	}
	return n, nil
}

// slotOf reads the number that a shell item and its child bag are named by, in
// the one way Windows writes it: "007" or a number beyond 31 bits is no slot.
func slotOf(name string) (int, bool) {
	n, err := strconv.ParseInt(name, 10, 32)
	return int(n), err == nil && n >= 0 && strconv.FormatInt(n, 10) == name
}

type emitter struct {
	enc *json.Encoder
	st  origin.Stamp // the evidence-asset identity branded onto JSONL rows
}

func (e *emitter) emit(r *record) error {
	r.Set(e.st)
	return e.enc.Encode(r)
}

const regfMagic = "regf"

func isLogFile(p string) bool {
	u := strings.ToUpper(p)
	return strings.HasSuffix(u, ".LOG") || strings.HasSuffix(u, ".LOG1") || strings.HasSuffix(u, ".LOG2")
}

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
			fmt.Fprintf(os.Stderr, "gosbe: skipping unreadable %s: %v\n", p, err)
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
	Name:     "gosbe",
	Formats:  []string{"json"},
	Discover: batchDiscover,
	Process:  batchProcess,
	Stamp:    origin.Hook,
}

// batchReplay is the GOSBE_REPLAY setting, resolved once by batchDiscover.
var batchReplay = true

// isUserHive reports whether p is named like a per-user hive (NTUSER.DAT or
// UsrClass.dat), the two hives that carry BagMRU.
func isUserHive(p string) bool {
	switch strings.ToUpper(filepath.Base(p)) {
	case "NTUSER.DAT", "USRCLASS.DAT":
		return true
	}
	return false
}

// batchDiscover resolves the replay setting (a bad value is a config error),
// then walks the input tree and keeps every NTUSER.DAT / UsrClass.dat that
// carries the regf signature.
func batchDiscover(cfg *batch.Config) ([]string, error) {
	replay, err := batch.ParseBool(cfg.Env("REPLAY", "1"))
	if err != nil {
		return nil, fmt.Errorf("%s_REPLAY: %w", cfg.Prefix, err)
	}
	batchReplay = replay
	files, err := collectInputs("", cfg.InputDir)
	if err != nil {
		return nil, err
	}
	var items []string
	for _, p := range files {
		if isUserHive(p) && !isLogFile(p) && looksLikeHive(p) {
			items = append(items, p)
		}
	}
	return items, nil
}

// batchProcess walks the BagMRU roots of one hive (replaying sibling
// .LOG1/.LOG2 into the work dir) into its JSONL record file.
func batchProcess(cfg *batch.Config, item, _ string, w io.Writer) (int, error) {
	e := &emitter{enc: json.NewEncoder(w), st: cfg.Stamp()}
	return runHive(item, cfg.WorkDir, batchReplay, cfg.Quiet(), e)
}

func Main(version, contractYML string) {
	batch.Entry(Tool, batch.Options{Version: version, Contract: contractYML})
	var (
		file    = flag.String("f", "", "single hive (NTUSER.DAT / UsrClass.dat) to parse")
		dir     = flag.String("d", "", "directory to scan recursively for hives (regf)")
		jsonDir = flag.String("json", "", "directory to write JSONL output to (default: stdout)")
		jsonF   = flag.String("jsonf", "", "JSONL file name (default: SBECmd_Output.json)")
		workDir = flag.String("work-dir", os.TempDir(), "writable dir for the recovered hive during .LOG replay")
		nl      = flag.Bool("nl", false, "no transaction logs: skip dirty-hive .LOG1/.LOG2 replay")
		quiet   = flag.Bool("q", false, "suppress per-file progress on stderr")
	)
	flag.Parse()

	if (*file == "") == (*dir == "") {
		fmt.Fprintln(os.Stderr, "gosbe: exactly one of -f <hive> or -d <dir> is required")
		flag.Usage()
		os.Exit(1)
	}
	dirMode := *dir != ""
	if dirMode {
		_ = os.MkdirAll(*workDir, 0o755)
	}
	inputs, err := collectInputs(*file, *dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gosbe: %v\n", err)
		os.Exit(1)
	}
	if len(inputs) == 0 {
		fmt.Fprintln(os.Stderr, "gosbe: no files found")
		os.Exit(1)
	}
	w, err := openOut(*jsonDir, *jsonF, "SBECmd_Output.json")
	if err != nil {
		fmt.Fprintf(os.Stderr, "gosbe: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		if w != os.Stdout {
			w.Close()
		}
	}()
	e := &emitter{enc: json.NewEncoder(w)}

	replay := !*nl
	failed, hives, bags := 0, 0, 0
	for _, p := range inputs {
		if dirMode && (isLogFile(p) || !looksLikeHive(p)) {
			continue
		}
		n, err := runHive(p, *workDir, replay, *quiet, e)
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "gosbe: FAILED %s: %v\n", p, err)
			continue
		}
		hives++
		bags += n
		if !*quiet {
			fmt.Fprintf(os.Stderr, "gosbe: %s: %d shellbags\n", p, n)
		}
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "gosbe: %d shellbags across %d hive(s)\n", bags, hives)
	}
	if dirMode && hives == 0 && failed == 0 {
		fmt.Fprintf(os.Stderr, "gosbe: no registry hives found under %s\n", *dir)
		os.Exit(1)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "gosbe: %d hive(s) failed to parse\n", failed)
		os.Exit(2)
	}
}
