// Package live collects a running Windows host's forensic artefacts the same
// shape diskimage materialises a disk image: the files each parser reads are
// pulled out of the live NTFS volume into a scratch tree under the work dir,
// their volume-relative path preserved, and the ordinary batch loop then runs
// over that tree exactly as it would over a mounted image or a loose evidence
// folder. The records land under <OUT_DIR>/<subtool>/live/, the scratch goes;
// nothing is written back to the host and the volume is opened read-only — the
// collection cannot modify the evidence.
//
// The files are read from their on-disk clusters over a raw volume handle, not
// through the file system, so the files the OS holds open — the registry hives,
// $MFT, the .evtx logs, SRUDB.dat, the per-user NTUSER.DAT — are read straight from
// the volume and the share locks never apply. gomount's ntfsfs reads the volume, on
// Velociraptor's go-ntfs, as it does for a disk image: what Windows has compressed
// is unpacked, and a damaged file is told of. So live mode stays inside the one
// static binary: no VSS, no external helper, no cgo.
//
// Raw volume reading is a Windows capability (\\.\C:) and needs Administrator;
// on every other OS Collect returns ErrUnsupported. The live analogue of
// diskimage's gomount materialise step, keyed by the same artefact-set names
// (windows-core is the union the sweep pulls).
package live

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	ntfs "www.velocidex.com/golang/go-ntfs/parser"

	"github.com/Get-Sybers/gomount/ntfsfs"

	"github.com/Get-Sybers/gowindowlicker/internal/contain"
)

// ErrUnsupported is returned by Collect on any OS but Windows: raw volume
// reading of a live host is a Windows-only capability.
var ErrUnsupported = errors.New("live mode is only supported on Windows (raw volume access)")

// HostDir is the item name a live run writes under — the live analogue of
// diskimage.ImageItemName(<image>). Records land at <OUT_DIR>/<subtool>/live/…
// and a sweep attributes each sub-run's summary to it, exactly as a disk image
// is attributed by its own name.
const HostDir = "live"

// pageSize / pageCache tune the paged reader over the volume handle. The page size
// is a multiple of 4096 so every read stays aligned to both 512e and 4Kn sector
// geometries (a raw \\.\C: handle rejects unaligned reads); the LRU bounds resident
// pages (64 KiB * 4096 ≈ 256 MiB worst case) so pulling a large $MFT does not grow
// without bound.
const (
	pageSize  = int64(64 * 1024)
	pageCache = 4096
)

// artefactSets maps each parser's gomount-style set name to the volume-relative
// paths it collects, '/'-separated as ntfsfs resolves them. A component may be
// a shell-style glob (`*.pf`, `$I*`, a bare `*` for "every entry here"); every
// matching file is pulled, its full volume path preserved under the scratch
// root so each parser's by-content or by-name discovery finds it unchanged
// (goese needs the SUM/ parent, gosbe the NTUSER.DAT/UsrClass.dat base name).
// The .LOG1/.LOG2 transaction logs ride along for the hive parsers that replay
// them (gore, goamcache). Keyed to the subs[].sets names in main.go.
var artefactSets = map[string][]string{
	"prefetch":   {`Windows/Prefetch/*.pf`},
	"srum":       {`Windows/System32/sru/SRUDB.dat`},
	"sum":        {`Windows/System32/LogFiles/Sum/*.mdb`},
	"recyclebin": {`$Recycle.Bin/*/$I*`},
	"mft":        {`$MFT`},
	"amcache": {
		`Windows/AppCompat/Programs/Amcache.hve`,
		`Windows/AppCompat/Programs/Amcache.hve.LOG1`,
		`Windows/AppCompat/Programs/Amcache.hve.LOG2`,
	},
	"shimcache": {
		`Windows/System32/config/SYSTEM`,
		`Windows/System32/config/SYSTEM.LOG1`,
		`Windows/System32/config/SYSTEM.LOG2`,
	},
	"winevt": {`Windows/System32/winevt/Logs/*.evtx`},
	"registry-core": {
		`Windows/System32/config/SYSTEM`, `Windows/System32/config/SYSTEM.LOG1`, `Windows/System32/config/SYSTEM.LOG2`,
		`Windows/System32/config/SOFTWARE`, `Windows/System32/config/SOFTWARE.LOG1`, `Windows/System32/config/SOFTWARE.LOG2`,
		`Windows/System32/config/SAM`, `Windows/System32/config/SAM.LOG1`, `Windows/System32/config/SAM.LOG2`,
		`Windows/System32/config/SECURITY`, `Windows/System32/config/SECURITY.LOG1`, `Windows/System32/config/SECURITY.LOG2`,
		`Windows/System32/config/DEFAULT`, `Windows/System32/config/DEFAULT.LOG1`, `Windows/System32/config/DEFAULT.LOG2`,
	},
	"ntuser": {
		`Users/*/NTUSER.DAT`, `Users/*/NTUSER.DAT.LOG1`, `Users/*/NTUSER.DAT.LOG2`,
	},
	"usrclass": {
		`Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat`,
		`Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG1`,
		`Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat.LOG2`,
	},
	"recent": {
		`Users/*/AppData/Roaming/Microsoft/Windows/Recent/*.lnk`,
		`Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*.automaticDestinations-ms`,
	},
	"timeline": {
		`Users/*/AppData/Local/ConnectedDevicesPlatform/*/ActivitiesCache.db`,
	},
}

// coreOrder is the deterministic order windows-core (the sweep's union) pulls
// its sets in — the artefact-class order of the repo README, matching the
// sweep's own execution order.
var coreOrder = []string{
	"prefetch", "srum", "sum", "recyclebin", "mft", "amcache", "shimcache",
	"winevt", "registry-core", "ntuser", "usrclass", "recent", "timeline",
}

// expand resolves the requested set names to the ordered, de-duplicated list of
// volume paths to pull. "windows-core" expands to every set in coreOrder; an
// unknown set contributes nothing (the parser simply finds its artefact
// missing, exactly as over a loose tree without it).
func expand(sets []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(name string) {
		for _, p := range artefactSets[name] {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	for _, s := range sets {
		if s == "windows-core" {
			for _, name := range coreOrder {
				add(name)
			}
			continue
		}
		add(s)
	}
	return out
}

// Collect pulls the named artefact sets out of the live volume into the scratch
// tree <work>/live and returns it, the live analogue of
// diskimage.MaterialiseImage. drive selects the volume: "", "auto" or a truthy
// word ("1"/"true"/"on"/"live") take the system drive, a letter ("C" or "C:")
// names one. A path that matches nothing is not an error — the tree is simply
// missing that artefact, like a loose folder without it — and a single file
// that cannot be copied is noted on stderr and skipped so one unreadable
// artefact never sinks the rest. The only hard errors are being unable to open
// or parse the volume (not elevated, bad drive, not NTFS) and an unwritable
// scratch dir; on any of them the half-built scratch tree is removed. When only
// some of the files could not be read, the tree comes beside the error.
func Collect(getenv func(string) string, work, drive string, sets []string) (string, error) {
	if !Supported() {
		return "", ErrUnsupported
	}

	scratch := filepath.Join(work, HostDir)
	if err := os.RemoveAll(scratch); err != nil {
		return "", fmt.Errorf("clear scratch %s: %w", scratch, err)
	}
	if err := os.MkdirAll(scratch, 0o755); err != nil {
		return "", fmt.Errorf("scratch under %s: %w", work, err)
	}

	reader, closer, err := openVolume(resolveDrive(getenv, drive))
	if err != nil {
		os.RemoveAll(scratch)
		return "", err
	}
	defer func() { _ = closer() }()

	paged, err := ntfs.NewPagedReader(reader, pageSize, pageCache)
	if err != nil {
		os.RemoveAll(scratch)
		return "", fmt.Errorf("page reader: %w", err)
	}
	to := &tree{dir: scratch}
	if err := contain.Call(func() error { return extract(paged, sets, to) }); err != nil {
		os.RemoveAll(scratch)
		return "", err
	}
	if to.notes > 0 {
		return scratch, fmt.Errorf("%d file(s) could not be read, or not in full (see stderr)", to.notes)
	}
	return scratch, nil
}

// sink takes the files that are collected, by their path on the volume.
type sink interface {
	create(volPath string) (io.WriteCloser, error)
	setTimes(volPath string, accessed, modified time.Time) // as they are on the volume
	remove(volPath string)                                 // one that could not be read to its end
	note(volPath string, err error)                        // what is wrong with one
}

// tree is a sink that is a folder.
type tree struct {
	dir   string
	notes int // how many there were
}

func (t *tree) path(volPath string) string {
	return filepath.Join(t.dir, filepath.FromSlash(volPath))
}

// create makes a file that is not there yet. NTFS stores names that Windows does not
// give: to it "a.lnk." is "a.lnk", which would lose its content to the other one, and
// NUL or COM1 is a device.
func (t *tree) create(volPath string) (io.WriteCloser, error) {
	if !filepath.IsLocal(filepath.FromSlash(volPath)) {
		return nil, errors.New("no file here can have that name")
	}
	dst := t.path(volPath)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
}

// setTimes lets the parsers that give the times of a file itself give those of the
// evidence, not those of the copy.
func (t *tree) setTimes(volPath string, accessed, modified time.Time) {
	if err := os.Chtimes(t.path(volPath), accessed, modified); err != nil {
		t.note(volPath, err)
	}
}

func (t *tree) remove(volPath string) { os.Remove(t.path(volPath)) }

func (t *tree) note(volPath string, err error) {
	t.notes++
	fmt.Fprintf(os.Stderr, "gowindowlicker live: %s: %v\n", volPath, err)
}

// extract copies the files of the named sets out of the volume.
func extract(volume io.ReaderAt, sets []string, to sink) error {
	v, err := ntfsfs.Open(volume, 0)
	if err != nil {
		return err
	}
	defer v.Close()
	if _, err := v.Stat("/"); err != nil {
		return err
	}
	for _, spec := range expand(sets) {
		var paths []string
		if err := contain.Call(func() error { paths = resolve(v, spec, to); return nil }); err != nil {
			to.note(spec, err)
		}
		for _, p := range paths {
			if err := contain.Call(func() error { return copyOut(v, p, to) }); err != nil {
				to.note(p, err)
			}
		}
	}
	return nil
}

// resolveDrive maps a drive setting to a bare upper-case drive letter. A truthy
// word, "auto" or empty take the system drive; anything else is read as a drive
// letter, tolerating a trailing colon.
func resolveDrive(getenv func(string) string, drive string) string {
	d := strings.TrimSpace(drive)
	if d == "" || isTruthy(d) || strings.EqualFold(d, "auto") {
		return defaultSystemDrive(getenv)
	}
	d = strings.ToUpper(strings.TrimSuffix(d, ":"))
	if d == "" {
		return defaultSystemDrive(getenv)
	}
	return d[:1]
}

// isTruthy reports whether a value just means "on" rather than naming a drive.
// "live" is included so the `live` positional word maps to the system drive.
func isTruthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on", "live":
		return true
	}
	return false
}

// resolve expands a '/'-separated spec to the paths that it can have on the volume: a
// glob component stands for every matching name in its folder, any other for itself,
// whether the volume has it or not.
func resolve(v *ntfsfs.FS, spec string, to sink) []string {
	paths := []string{""}
	comps := strings.Split(spec, "/")
	for i, comp := range comps {
		var next []string
		for _, p := range paths {
			if !strings.ContainsAny(comp, "*?[") {
				next = append(next, path.Join(p, comp))
				continue
			}
			entries, err := v.ReadDir(p)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				to.note(p, err) // some of its files may be missing
			}
			for _, e := range entries {
				folder := i < len(comps)-1
				if ok, _ := path.Match(strings.ToLower(comp), strings.ToLower(e.Name)); ok && e.IsDir == folder {
					next = append(next, path.Join(p, e.Name))
				}
			}
		}
		paths = next
	}
	return paths
}

// maxFile bounds a file that is copied. A sparse one can claim any size, and would
// fill the scratch folder with zeros.
const maxFile = 64 << 30

// copyOut writes one file's content to its volume-relative path; one that the volume
// does not have is no error. The content is read from the volume's clusters, so a file
// the OS holds open is copied all the same.
func copyOut(v *ntfsfs.FS, p string, to sink) (err error) {
	e, err := v.Stat(p)
	if errors.Is(err, fs.ErrNotExist) || err == nil && e.IsDir {
		return nil
	}
	if err != nil {
		return notCollected(err)
	}
	if e.Size > maxFile {
		return notCollected(fmt.Errorf("it claims %d bytes", e.Size))
	}
	r, err := v.Open(p)
	if err != nil {
		return notCollected(err)
	}
	defer r.Close()
	w, err := to.create(p)
	if err != nil {
		return notCollected(err)
	}
	n := int64(0)
	defer func() {
		cerr := w.Close()
		if n == e.Size && cerr == nil {
			to.setTimes(p, e.Atime, e.Mtime)
			return // all of it is there, if with zeros for what is damaged, which err says
		}
		to.remove(p)
		err = notCollected(cmp.Or(err, cerr, fmt.Errorf("%d of its %d bytes are there", n, e.Size)))
	}()
	n, err = io.Copy(w, r)
	return err
}

func notCollected(err error) error { return fmt.Errorf("not collected: %w", err) }
