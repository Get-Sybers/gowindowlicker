package hive

import (
	"errors"
	"fmt"
	"io"
	"os"

	"www.velocidex.com/golang/regparser"
)

// OpenFile opens the hive at path. With replay, what Windows had logged beside it
// (.LOG1, .LOG2) but not yet written to it is applied to a copy in workDir, and
// the copy is read. If that does not work the hive is read as it is: Replayed and
// ReplayErr tell. Close removes the copy.
func OpenFile(path, workDir string, replay bool) (*Hive, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	closeFile := func() { f.Close() }
	var replayed bool
	var replayErr error
	if replay {
		var logs []*os.File
		for _, suffix := range []string{".LOG1", ".LOG2"} {
			if l, err := os.Open(path + suffix); err == nil {
				defer l.Close()
				logs = append(logs, l)
			}
		}
		if len(logs) > 0 {
			recovered, err := recoverHive(f, logs, workDir)
			if replayed, replayErr = err == nil, err; replayed {
				f.Close()
				f = recovered
				closeFile = func() { f.Close(); os.Remove(f.Name()) }
			}
		}
	}
	size, err := sizeOf(f)
	if err != nil {
		closeFile()
		return nil, err
	}
	h, err := Open(f, size)
	if err != nil {
		closeFile()
		return nil, err
	}
	h.Replayed, h.ReplayErr, h.close = replayed, replayErr, closeFile
	return h, nil
}

// Warn tells on stderr what the records of the hive at path lack: the changes of
// logs that could not be replayed, and what damage put out of reach.
func (h *Hive) Warn(tool, path string) {
	if h.ReplayErr != nil {
		fmt.Fprintf(os.Stderr, "%s: WARNING %s: committed (.LOG replay failed: %v)\n", tool, path, h.ReplayErr)
	}
	if h.short {
		fmt.Fprintf(os.Stderr, "%s: WARNING %s: %s\n", tool, path, damaged)
	}
}

// recoverHive applies the logs to a copy of the hive in workDir.
func recoverHive(f *os.File, logs []*os.File, workDir string) (*os.File, error) {
	for _, l := range logs {
		if err := checkLog(f, l); err != nil {
			return nil, fmt.Errorf("%s: %w", l.Name(), err)
		}
	}
	// regparser puts the copy where the environment says, and it prints to
	// stdout, which the records may be on
	old, had := os.LookupEnv("TMPDIR")
	os.Setenv("TMPDIR", workDir)
	defer func() {
		if had {
			os.Setenv("TMPDIR", old)
		} else {
			os.Unsetenv("TMPDIR")
		}
	}()
	stdout := os.Stdout
	if null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		os.Stdout = null
		defer func() { os.Stdout = stdout; null.Close() }()
	}
	return regparser.RecoverHive(f, logs...)
}

// checkLog goes through the entries of a transaction log the way regparser will,
// and refuses one it would not survive: an entry without a length keeps it at the
// same place for ever, and numbers and sizes of pages are allocated as they come.
// Logs that regparser refuses or leaves out itself pass.
func checkLog(f, l *os.File) error {
	hive, err := sizeOf(f)
	if err != nil {
		return err
	}
	size, err := sizeOf(l)
	if err != nil {
		return err
	}
	// it grows by the pages in the log, and by a new bin that they lie in
	if hive += size + maxData; hive > maxSize {
		return fmt.Errorf("a hive and log of %d bytes together", hive-maxData)
	}
	var base, own [32]byte
	_, _ = f.ReadAt(base[:], 0)
	_, _ = l.ReadAt(own[:], 0)
	if kind := le32(own[28:]); kind == 1 || kind == 2 || le32(own[4:]) < le32(base[8:]) {
		return nil // the format before Windows 8.1, or older than the hive
	}
	for off := int64(0x200); off < size; {
		var head [40]byte
		_, _ = l.ReadAt(head[:], off)
		if string(head[:4]) != "HvLE" || le32(head[12:]) == le32(own[8:]) {
			return nil // where regparser stops, too
		}
		length, pages := int64(le32(head[4:])), int64(le32(head[20:]))
		left := length - 40 - 8*pages
		if length > size-off || left < 0 {
			return fmt.Errorf("the entry at %#x claims %d bytes and %d pages", off, length, pages)
		}
		refs := make([]byte, 8*pages)
		if _, err := l.ReadAt(refs, off+40); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for ; len(refs) > 0; refs = refs[8:] {
			at, n := int64(le32(refs)), int64(le32(refs[4:]))
			if left -= n; left < 0 || binsAt+at+n > hive {
				return fmt.Errorf("the entry at %#x has a page of %d bytes for %#x", off, n, at)
			}
		}
		off += length
	}
	return nil
}

func sizeOf(f *os.File) (int64, error) {
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}
