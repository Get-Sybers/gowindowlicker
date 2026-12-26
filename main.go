// gowindowlicker — the Windows artefact matrix as ONE structured binary:
// every Windows parser lives here as a package and a sub-tool of this
// single static binary. There are no standalone per-parser binaries or
// images: gowindowlicker is the Windows tool. Each parser keeps its
// canonical tool name, its `<SUBTOOL>_*` env block, its record shapes and
// its record-file name (`goprefetch.jsonl`, `gore.jsonl`, …) — the
// interface byakugan and the pipeline consume.
//
//	gowindowlicker                     every parser — the default sweep,
//	                                   GOWINDOWLICKER_* driven
//	gowindowlicker live                every parser over the LIVE Windows host
//	                                   (= GOWINDOWLICKER_LIVE=1)
//	gowindowlicker <subtool>           one parser's env-driven batch mode,
//	                                   under its canonical <SUBTOOL>_* block
//	gowindowlicker <subtool> <args>    that parser's argv debug pass-through
//	                                   (-f FILE | -d DIR | --tar, …)
//	gowindowlicker --version | --print-contract
//
// A disk image is an item too (imageitem.go): GOWINDOWLICKER_IMAGE (or a
// sub-tool's <SUBTOOL>_IMAGE) names one under the input tree — or every
// image directly under it is taken — and the parsers run ON the image: the
// baked-in gomount pulls their artefact sets out of the OS volume into the
// work dir, the batch loop runs over that, records land flat at
// <OUT_DIR>/<subtool>/<asset-id>.jsonl, the scratch goes. Nothing is exported.
//
// The LIVE host is the same shape (live.go): GOWINDOWLICKER_LIVE (or a
// sub-tool's <SUBTOOL>_LIVE), or the `live` word, runs the parsers ON the
// running Windows machine — the same artefact sets are pulled off the raw
// NTFS volume (\\.\C:) by go-ntfs, so the files the OS holds open are read
// from their clusters all the same, into the work dir; records land flat at
// <OUT_DIR>/<subtool>/<asset-id>.jsonl, the scratch goes. Read-only, Windows-only,
// Administrator required. Live and image are mutually exclusive.
//
// (`lick` stays accepted as the explicit word for the default run.) The
// multi-tool dispatcher shape of docs/framework/04 §4.3. The calling
// vocabulary is the sub-tool names — there is no stream or model-word
// vocabulary — and there is no layered knowledge store: the Windows
// artefacts are self-contained, so every sub-run is independent and the
// sweep has no layers.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Get-Sybers/gopinfo/diskimage"
	"github.com/Get-Sybers/gopinfo/toolkit"

	batch "github.com/Get-Sybers/gopinfo/framework"

	"github.com/Get-Sybers/gowindowlicker/amcache"
	"github.com/Get-Sybers/gowindowlicker/appcompat"
	"github.com/Get-Sybers/gowindowlicker/ese"
	"github.com/Get-Sybers/gowindowlicker/evtx"
	"github.com/Get-Sybers/gowindowlicker/jle"
	"github.com/Get-Sybers/gowindowlicker/le"
	"github.com/Get-Sybers/gowindowlicker/live"
	"github.com/Get-Sybers/gowindowlicker/mft"
	"github.com/Get-Sybers/gowindowlicker/origin"
	"github.com/Get-Sybers/gowindowlicker/prefetch"
	"github.com/Get-Sybers/gowindowlicker/rb"
	"github.com/Get-Sybers/gowindowlicker/re"
	"github.com/Get-Sybers/gowindowlicker/sbe"
	"github.com/Get-Sybers/gowindowlicker/wxt"
)

//go:embed contract.yml
var contractYML string

// version is stamped at build time via -ldflags (-X main.version).
var version = "0.0.0-dev"

// argvMain is a parser package's Main: batch.Entry plus the tool's argv
// debug modes on the global flag set. It never returns on the batch,
// --version and --print-contract paths, and exits itself on argv errors.
type argvMain func(version, contractYML string)

// sub is one embedded parser. Order is the sweep execution order,
// deterministic: the artefact-class order of the repo README.
type sub struct {
	name string
	tool batch.Tool
	main argvMain
	// sets are the gomount artefact sets this parser reads off a disk
	// image (gomount/materialise-sets.yml); the sweep pulls windows-core,
	// the union of them all, once per image.
	sets []string
}

var subs = []sub{
	{"goprefetch", prefetch.Tool, prefetch.Main, []string{"prefetch"}},
	{"goese", ese.Tool, ese.Main, []string{"srum", "sum"}},
	{"gorb", rb.Tool, rb.Main, []string{"recyclebin"}},
	{"gomft", mft.Tool, mft.Main, []string{"mft"}},
	{"goamcache", amcache.Tool, amcache.Main, []string{"amcache"}},
	{"goappcompat", appcompat.Tool, appcompat.Main, []string{"shimcache"}},
	{"goevtx", evtx.Tool, evtx.Main, []string{"winevt"}},
	{"gore", re.Tool, re.Main, []string{"registry-core", "ntuser", "usrclass", "amcache"}},
	{"gosbe", sbe.Tool, sbe.Main, []string{"ntuser", "usrclass"}},
	{"gole", le.Tool, le.Main, []string{"recent"}},
	{"gojle", jle.Tool, jle.Main, []string{"recent"}},
	{"gowxt", wxt.Tool, wxt.Main, []string{"timeline"}},
}

// sweepSets is what the sweep pulls out of an image or the live host: every
// parser's sets in one.
var sweepSets = []string{"windows-core"}

// liveCollect is the live-host artefact collector (live.Collect) — the live
// analogue of diskimage.MaterialiseImage. It is a package variable so a test
// can stage a scratch tree in its place, the way the image path swaps gomount
// through GOMOUNT_BIN.
var liveCollect = live.Collect

func main() { os.Exit(run(os.Args[1:], os.Getenv, os.Stdout)) }

// run is main's testable body: no arguments is every parser (the default
// sweep), a subtool name is one parser.
func run(args []string, getenv func(string) string, stdout io.Writer) int {
	if len(args) == 1 {
		switch strings.TrimLeft(args[0], "-") {
		case "version":
			fmt.Fprintf(stdout, "gowindowlicker %s\n", version)
			return 0
		case "print-contract":
			_, _ = io.WriteString(stdout, contractYML)
			return 0
		}
	}
	if len(args) == 0 || (len(args) == 1 && args[0] == "lick") {
		return runLick(getenv, stdout)
	}
	// `live` is the explicit word for a sweep of the live host, the live
	// analogue of `lick`: it forces GOWINDOWLICKER_LIVE on (the system drive)
	// unless the variable already names a drive.
	if len(args) == 1 && args[0] == "live" {
		return runLick(forceLive(getenv), stdout)
	}
	for _, s := range subs {
		if s.name != args[0] {
			continue
		}
		if len(args) == 1 {
			pfx := batch.Prefix(s.tool.Name)
			if lv := getenv(pfx + "_LIVE"); lv != "" {
				return runSubOnLive(s, lv, getenv, stdout)
			}
			if img := getenv(pfx + "_IMAGE"); img != "" {
				return runSubOnImage(s, img, getenv, stdout)
			}
			return runSubBatch(s, getenv, stdout)
		}
		// argv debug pass-through: hand the rest of the command line to
		// the parser's own Main, busybox-style. It exits the process.
		os.Args = append([]string{"gowindowlicker " + s.name}, args[1:]...)
		s.main(version, contractYML)
		return 0
	}
	fmt.Fprintf(os.Stderr, "gowindowlicker: unknown sub-tool %q\n", args[0])
	usage()
	return 2
}

func usage() {
	names := make([]string, len(subs))
	for i, s := range subs {
		names[i] = s.name
	}
	fmt.Fprintln(os.Stderr, "usage: gowindowlicker                      (every parser — the default sweep, GOWINDOWLICKER_* driven)\n"+
		"       gowindowlicker live                 (every parser over the LIVE Windows host; = GOWINDOWLICKER_LIVE=1)\n"+
		"       gowindowlicker <subtool>            (one parser's env-driven batch: "+strings.Join(names, " ")+")\n"+
		"       gowindowlicker <subtool> <args>     (that parser's argv debug pass-through: -f FILE | -d DIR | --tar, …)\n"+
		"       gowindowlicker --version | --print-contract")
}

// lickSummary is the sweep's single stdout JSON line: the aggregate roll-up
// with every subtool's own summary embedded.
type lickSummary struct {
	Tool      string          `json:"tool"`
	Version   string          `json:"version"`
	Status    string          `json:"status"`
	Inputs    int             `json:"inputs"`
	Processed int             `json:"processed"`
	Skipped   int             `json:"skipped"`
	Failed    int             `json:"failed"`
	Records   int             `json:"records"`
	Live      bool            `json:"live,omitempty"`   // the run was a live-host sweep
	Images    []string        `json:"images,omitempty"` // the disk images run on, by item name
	Subtools  []batch.Summary `json:"subtools"`
	Failures  []batch.Failure `json:"failures,omitempty"` // an image that could not be read
	Exit      int             `json:"exit"`
	Started   string          `json:"started"`
	DurationS float64         `json:"duration_s"`
}

// runSubOnImage is one parser's batch mode over ONE disk image: its sets are
// pulled into scratch, the batch loop runs over that tree, and the flattened
// records land at <OUT_DIR>/<asset-id>.jsonl; the parser's ordinary summary
// line is printed.
func runSubOnImage(s sub, selected string, getenv func(string) string, stdout io.Writer) int {
	pfx := batch.Prefix(s.tool.Name) + "_"
	get := func(suffix, def string) string {
		if v := getenv(pfx + suffix); v != "" {
			return v
		}
		return def
	}
	in, out, work := get("INPUT_DIR", "/input"), get("OUT_DIR", "/output"), get("WORK_DIR", "/work")
	images, names, err := selectImages(in, selected)
	if err != nil {
		return configErrorSummary(s.name, err, stdout)
	}
	name := names[images[0]]
	scratch, partial := materialise(getenv, work, name.item, images[0], s.sets)
	if scratch == "" {
		return configErrorSummary(s.name, partial, stdout)
	}
	return runSubOnScratch(s, getenv, out, work, scratch, name.asset, images[0], partial, stdout)
}

// runSubOnScratch runs one parser over the scratch tree that was pulled from item, a disk
// image or the live host, and removes the tree. partial is why some of item is missing in
// it: the summary then says so, whatever the parser made of the rest.
func runSubOnScratch(s sub, getenv func(string) string, out, work, scratch, asset, item string, partial error, stdout io.Writer) int {
	defer os.RemoveAll(scratch)
	var buf bytes.Buffer
	code := runFlat(s.tool, batch.Options{Version: version, Contract: contractYML}, getenv,
		map[string]string{"INPUT_DIR": scratch, "IMAGE": "", "LIVE": ""},
		out, work, scratch, asset, map[string]bool{}, &buf)
	var sum batch.Summary
	if partial == nil || json.Unmarshal(buf.Bytes(), &sum) != nil {
		_, _ = stdout.Write(buf.Bytes())
		return code
	}
	fmt.Fprintf(os.Stderr, "gowindowlicker %s: %v\n", s.name, partial)
	sum.Failed++
	sum.Failures = append(sum.Failures, batch.Failure{Item: item, Error: partial.Error()})
	if sum.Exit < 2 { // all went well, or there was nothing for the parser
		sum.Status, sum.Exit = "partial", 3
	}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(&sum)
	return sum.Exit
}

// imageName is how a run calls a disk image.
type imageName struct {
	item  string // in the summary, and for its scratch tree
	asset string // for its record files, where no identifier of the disk is known
}

// selectImages resolves the IMAGE setting to the images of a run, and names them so that
// no two share a scratch tree or a record file: "a b.E01" and "a_b.E01" fold to one name.
// Every image under the input counts, whether this run reads it or not, so an image has
// the same name in a run of its own as in one over all.
func selectImages(in, selected string) ([]string, map[string]imageName, error) {
	images, err := diskimage.SelectedImages(in, selected)
	if err != nil {
		return nil, nil, err
	}
	all := diskimage.DiscoverImages(in)
	for i, img := range images {
		if slices.Contains(all, img) {
			continue
		}
		if same := slices.IndexFunc(all, func(p string) bool { return sameFile(p, img) }); same >= 0 {
			images[i] = all[same] // selected by another path
		} else {
			all = append(all, img) // one in a folder further down
		}
	}
	items := diskimage.ImageItemNames(in, all)
	assets := make(map[string]string, len(items))
	for img, item := range items {
		assets[img] = origin.SanitizeName(item)
	}
	toolkit.SeparateNames(in, assets) // more characters fold to one there
	names := make(map[string]imageName, len(items))
	for img, item := range items {
		names[img] = imageName{item: item, asset: assets[img]}
	}
	return images, names, nil
}

func sameFile(a, b string) bool {
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

// runSubOnLive is one parser's batch mode over the LIVE host: its sets are
// pulled off the live volume into scratch, the batch loop runs over that tree,
// and the flattened records land at <OUT_DIR>/<asset-id>.jsonl (the live host
// dir name, as a live run has no manifest); the parser's ordinary summary line
// is printed. The live analogue of runSubOnImage; drive names the volume ("" /
// a truthy word = the system drive, a letter names one).
func runSubOnLive(s sub, drive string, getenv func(string) string, stdout io.Writer) int {
	pfx := batch.Prefix(s.tool.Name) + "_"
	get := func(suffix, def string) string {
		if v := getenv(pfx + suffix); v != "" {
			return v
		}
		return def
	}
	out, work := get("OUT_DIR", "/output"), get("WORK_DIR", "/work")
	scratch, partial := liveCollect(getenv, work, drive, s.sets)
	if scratch == "" {
		return configErrorSummary(s.name, partial, stdout)
	}
	return runSubOnScratch(s, getenv, out, work, scratch, live.HostDir, live.HostDir, partial, stdout)
}

// runSubBatch is one parser's plain env-driven batch mode — no image, no live:
// the loose-evidence case DX drives for a single sub-tool (e.g. goevtx over one
// host's extracted logs). It runs through the flatten wrapper so the records
// land at <OUT_DIR>/<asset-id>.jsonl — one file, named by the manifest asset id
// or (loose, as here) the input host dir — instead of the runtime's
// <item>/<subtool>.jsonl tree.
func runSubBatch(s sub, getenv func(string) string, stdout io.Writer) int {
	pfx := batch.Prefix(s.tool.Name) + "_"
	get := func(suffix, def string) string {
		if v := getenv(pfx + suffix); v != "" {
			return v
		}
		return def
	}
	out, in, work := get("OUT_DIR", "/output"), get("INPUT_DIR", "/input"), get("WORK_DIR", "/work")
	return runFlat(s.tool, batch.Options{Version: version, Contract: contractYML}, getenv,
		map[string]string{}, out, work, "", filepath.Base(in), map[string]bool{}, stdout)
}

// forceLive wraps getenv so GOWINDOWLICKER_LIVE reads as on (the system drive)
// when it is unset — the `live` word's effect — while an explicit drive in the
// variable is left to stand.
func forceLive(getenv func(string) string) func(string) string {
	return func(k string) string {
		if k == "GOWINDOWLICKER_LIVE" {
			if v := getenv(k); v != "" {
				return v
			}
			return "1"
		}
		return getenv(k)
	}
}

// configErrorSummary prints a parser-shaped config_error summary line.
func configErrorSummary(tool string, err error, stdout io.Writer) int {
	fmt.Fprintf(os.Stderr, "gowindowlicker %s: %v\n", tool, err)
	sum := batch.Summary{Tool: tool, Version: version, Status: "config_error", Outputs: []string{},
		Error: err.Error(), Exit: 2, Started: time.Now().UTC().Format(time.RFC3339)}
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(sum)
	return 2
}

// runLick executes every parser over the same input tree, each through the
// ordinary batch runtime (into a private temp), then flattens the result to
// <OUT_DIR>/<subtool>/<asset-id>.jsonl, and prints one aggregate summary line.
// Format stays per parser (three of the twelve are JSONL-only), so a sub-tool's
// own <SUBTOOL>_FORMAT falls through the shim untouched.
func runLick(getenv func(string) string, stdout io.Writer) int {
	get := func(suffix, def string) string {
		if v := getenv("GOWINDOWLICKER_" + suffix); v != "" {
			return v
		}
		return def
	}
	in := get("INPUT_DIR", "/input")
	out := get("OUT_DIR", "/output")
	work := get("WORK_DIR", "/work")
	force := get("FORCE", "0")
	level := get("LOG_LEVEL", "info")

	started := time.Now()
	sum := &lickSummary{
		Tool: "gowindowlicker", Version: version, Subtools: []batch.Summary{},
		Started: started.UTC().Format(time.RFC3339),
	}

	// the passes: the LIVE host, or every disk image, or the loose tree — each
	// pulled into scratch and run as its own host under
	// <OUT_DIR>/<subtool>/<host>/ (the loose tree writes directly under
	// <subtool>/). Live and images are mutually exclusive: the live host is one
	// source to run ON, not a tree holding images.
	type pass struct{ in, host, asset, scratch string }
	var passes []pass
	sawOK, sawPartial, sawConfig := false, false, false

	if liveSel := get("LIVE", ""); liveSel != "" {
		scratch, err := liveCollect(getenv, work, liveSel, sweepSets)
		if err != nil {
			sum.Failures = []batch.Failure{{Item: live.HostDir, Error: err.Error()}}
			fmt.Fprintf(os.Stderr, "gowindowlicker: live: %v\n", err)
			if scratch == "" {
				sum.Status, sum.Exit = "config_error", 2
				return writeLick(sum, started, stdout)
			}
			sum.Failed++
			sawPartial = true // some of its artefacts are there
		}
		sum.Live = true
		passes = append(passes, pass{in: scratch, host: live.HostDir, asset: live.HostDir, scratch: scratch})
	} else {
		selected := get("IMAGE", "")
		images, names, err := selectImages(in, selected)
		if err != nil {
			sum.Status, sum.Exit = "config_error", 2
			sum.Failures = []batch.Failure{{Item: selected, Error: err.Error()}}
			fmt.Fprintf(os.Stderr, "gowindowlicker: %v\n", err)
			return writeLick(sum, started, stdout)
		}
		if selected == "" {
			passes = append(passes, pass{in: in, asset: filepath.Base(in)})
		}
		for _, img := range images {
			name := names[img]
			scratch, err := materialise(getenv, work, name.item, img, sweepSets)
			if err != nil {
				fmt.Fprintf(os.Stderr, "gowindowlicker: %s: %v\n", name.item, err)
				sum.Failed++
				sum.Failures = append(sum.Failures, batch.Failure{Item: img, Error: err.Error()})
				sawPartial = true
			}
			if scratch == "" {
				continue // else some of its artefacts are there
			}
			sum.Images = append(sum.Images, name.item)
			passes = append(passes, pass{in: scratch, host: name.item, asset: name.asset, scratch: scratch})
		}
	}

	opened := map[string]bool{} // final files opened this sweep: first touch truncates, a later same-asset pass appends
	for _, p := range passes {
		for _, s := range subs {
			var buf bytes.Buffer
			code := runFlat(s.tool, batch.Options{Version: version, Contract: contractYML}, getenv,
				map[string]string{"INPUT_DIR": p.in, "WORK_DIR": work, "FORCE": force, "LOG_LEVEL": level, "IMAGE": "", "LIVE": ""},
				filepath.Join(out, s.name), work, p.scratch, p.asset, opened, &buf)
			var ss batch.Summary
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &ss); err != nil {
				ss = batch.Summary{Tool: s.name, Status: "config_error", Exit: code}
			}
			if p.host != "" {
				ss.Subtool = p.host // which image this sub-run was
			}
			sum.Subtools = append(sum.Subtools, ss)
			sum.Inputs += ss.Inputs
			sum.Processed += ss.Processed
			sum.Skipped += ss.Skipped
			sum.Failed += ss.Failed
			sum.Records += ss.Records
			switch code {
			case 0:
				sawOK = true
			case 2:
				sawConfig = true
			case 3:
				sawPartial = true
				sawOK = true
			}
		}
		if p.scratch != "" {
			os.RemoveAll(p.scratch)
		}
	}
	switch {
	case sawConfig:
		sum.Status, sum.Exit = "config_error", 2
	case sawPartial && sawOK:
		sum.Status, sum.Exit = "partial", 3
	case sawPartial:
		sum.Status, sum.Exit = "partial", 3
	case sawOK:
		sum.Status, sum.Exit = "ok", 0
	default:
		sum.Status, sum.Exit = "nothing", 1
	}
	return writeLick(sum, started, stdout)
}

// writeLick stamps the duration and prints the one aggregate line.
func writeLick(sum *lickSummary, started time.Time, stdout io.Writer) int {
	sum.DurationS = float64(int64(time.Since(started).Seconds()*1000)) / 1000
	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(sum); err != nil {
		fmt.Fprintf(os.Stderr, "gowindowlicker: write summary: %v\n", err)
		return 2
	}
	return sum.Exit
}

// shimEnv maps a subtool's reserved variables onto the sweep's values while
// letting every other variable fall through to the real environment.
func shimEnv(t batch.Tool, getenv func(string) string, vals map[string]string) func(string) string {
	pfx := batch.Prefix(t.Name) + "_"
	return func(k string) string {
		if suffix, ok := strings.CutPrefix(k, pfx); ok {
			if v, set := vals[suffix]; set {
				return v
			}
		}
		return getenv(k)
	}
}
