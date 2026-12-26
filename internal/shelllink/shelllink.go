// Package shelllink reads Windows shell links (.lnk) as far as the records need
// them: header, LinkInfo and strings. golnk parses the first two, behind the
// check of the offsets that golnk slices by; the strings are read here.
package shelllink

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	lnk "github.com/parsiya/golnk"

	"github.com/Get-Sybers/gowindowlicker/internal/wintext"
)

// MaxSize is how much of a file is read as a shell link. The header, the target
// ID list, LinkInfo and five strings of 65535 characters take less than 1 MiB;
// links padded with junk behind them, to be too large to scan, are read all the
// same.
const MaxSize = 4 << 20

// Read parses the shell link in data. The target ID list and the extra data
// blocks are in no record and stay empty.
func Read(data []byte) (f lnk.LnkFile, err error) {
	r, size := bytes.NewReader(data), uint64(len(data))
	if f.Header, err = lnk.Header(r, size); err != nil {
		return f, fmt.Errorf("header: %w", err)
	}
	if f.Header.LinkFlags["HasLinkTargetIDList"] {
		var n uint16
		if err = binary.Read(r, binary.LittleEndian, &n); err != nil {
			return f, fmt.Errorf("target ID list: %w", err)
		}
		if _, err = r.Seek(int64(n), io.SeekCurrent); err != nil {
			return f, fmt.Errorf("target ID list: %w", err)
		}
	}
	if f.Header.LinkFlags["HasLinkInfo"] {
		if err = checkLinkInfo(data[len(data)-r.Len():]); err != nil {
			return f, fmt.Errorf("link info: %w", err)
		}
		if f.LinkInfo, err = lnk.LinkInfo(r, size); err != nil {
			return f, fmt.Errorf("link info: %w", err)
		}
		f.LinkInfo.LocalBasePathUnicode = unicodeAt(f.LinkInfo, f.LinkInfo.LocalBasePathOffsetUnicode)
		f.LinkInfo.CommonPathSuffixUnicode = unicodeAt(f.LinkInfo, f.LinkInfo.CommonPathSuffixOffsetUnicode)
	}
	if f.StringData, err = stringData(r, f.Header.LinkFlags); err != nil {
		return f, fmt.Errorf("strings: %w", err)
	}
	return f, nil
}

// checkLinkInfo refuses a LinkInfo section, and a VolumeID in it, with an offset
// beyond its own end: golnk slices by them unchecked, and the panic would end
// the whole run. What is too short to hold its offsets golnk refuses itself.
func checkLinkInfo(b []byte) error {
	info, ok := section(b)
	if !ok || len(info) < 28 {
		return nil
	}
	flags, volume := le32(info, 8), le32(info, 12)
	offsets := []int{le32(info, 24)} // CommonPathSuffix
	if flags&1 != 0 {
		offsets = append(offsets, volume, le32(info, 16)) // VolumeID, LocalBasePath
	}
	if flags&2 != 0 {
		offsets = append(offsets, le32(info, 20)) // CommonNetworkRelativeLink
	}
	for _, off := range offsets {
		if off > len(info) {
			return fmt.Errorf("offset %d beyond its %d bytes", off, len(info))
		}
	}
	if flags&1 == 0 {
		return nil
	}
	vol, ok := section(info[volume:])
	if !ok || len(vol) < 16 {
		return nil
	}
	label := le32(vol, 12)
	if label == 0x14 && len(vol) >= 20 { // a Unicode label, at another offset
		label = le32(vol, 16)
	}
	if label > len(vol) {
		return fmt.Errorf("volume label at %d beyond the %d bytes of the volume ID", label, len(vol))
	}
	return nil
}

// section returns the section b begins with: its first four bytes are its size,
// themselves included.
func section(b []byte) ([]byte, bool) {
	if len(b) < 4 {
		return nil, false
	}
	n := le32(b, 0)
	if n < 4 || n > len(b) {
		return nil, false
	}
	return b[:n], true
}

func le32(b []byte, off int) int { return int(binary.LittleEndian.Uint32(b[off:])) }

// unicodeAt reads the NUL-terminated Unicode string at off in the LinkInfo
// section, "" when the link has none.
func unicodeAt(info lnk.LinkInfoSection, off uint32) string {
	if off == 0 || int(off) >= len(info.Raw) {
		return ""
	}
	return wintext.UTF16Z(info.Raw[off:])
}

// stringData reads the strings the header announces, in their fixed order.
// golnk takes every UTF-16 unit for a UTF-8 byte, which loses each letter that
// is not ASCII, and counts their bytes in 16 bits: a link with 32768 or more
// characters of arguments, the way malicious links hide what they run, came out
// cut short or not at all.
func stringData(r io.Reader, flags lnk.FlagMap) (s lnk.StringDataSection, err error) {
	for _, str := range []struct {
		flag string
		to   *string
	}{
		{"HasName", &s.NameString},
		{"HasRelativePath", &s.RelativePath},
		{"HasWorkingDir", &s.WorkingDir},
		{"HasArguments", &s.CommandLineArguments},
		{"HasIconLocation", &s.IconLocation},
	} {
		if !flags[str.flag] {
			continue
		}
		var count uint16 // of characters
		if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
			return s, fmt.Errorf("%s: %w", str.flag, err)
		}
		size := int(count)
		if flags["IsUnicode"] {
			size *= 2
		}
		b := make([]byte, size)
		if _, err := io.ReadFull(r, b); err != nil {
			return s, fmt.Errorf("%s: %w", str.flag, err)
		}
		if flags["IsUnicode"] {
			*str.to = wintext.UTF16(b)
		} else {
			*str.to = string(b)
		}
	}
	return s, nil
}
