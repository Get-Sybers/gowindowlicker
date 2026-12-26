package prefetch

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	prefetch "www.velocidex.com/golang/go-prefetch"

	"github.com/Get-Sybers/gomount/xpress"
)

// maxSize bounds a prefetch file, both as it is on disk and decompressed. A large
// one has a few hundred KB.
const maxSize = 16 << 20

// load reads a prefetch file through go-prefetch; damage says what of the file is
// missing, if anything. It changes b.
//
// The compression of Windows 10 and 11 is undone by gomount's xpress: go-prefetch
// allocates the size that a file announces, 4 GB for one of a few bytes, and reads
// past the end of data that break off.
func load(b []byte) (info *prefetch.PrefetchInfo, damage string, err error) {
	if bytes.HasPrefix(b, []byte("MAM\x04")) && len(b) >= 8 {
		size := binary.LittleEndian.Uint32(b[4:])
		if size > maxSize {
			return nil, "", fmt.Errorf("it announces %d bytes", size)
		}
		if b, err = xpress.Unpack(b[8:], int(size)); err != nil {
			if len(b) == 0 {
				return nil, "", err
			}
			damage = fmt.Sprintf("only %d of %d bytes can be decompressed", len(b), size)
		}
	}
	if len(b) < 8 || string(b[4:8]) != "SCCA" {
		return nil, "", errors.New("not a prefetch file (bad signature)")
	}
	if lost := mendNames(b); lost > 0 && damage == "" {
		damage = fmt.Sprintf("the names of %d accessed file(s) are not in the file", lost)
	}
	info, err = prefetch.LoadPrefetch(bytes.NewReader(b))
	return info, damage, err
}

// mendNames empties the entries of the table of accessed files whose name is not in
// the file, and returns how many. go-prefetch follows them anywhere: it takes up to
// four billion entries, and 4 MB for the name of each.
func mendNames(b []byte) int {
	const header, information = 84, 68 // their size; that of the second at least
	entry, name := 32, 12
	if binary.LittleEndian.Uint32(b) == 17 {
		entry, name = 20, 8
	}
	if len(b) < header+8 {
		return 0 // no number of entries; go-prefetch reads zeros
	}
	u32 := func(off int) int {
		if off+4 > len(b) {
			return 0
		}
		return int(binary.LittleEndian.Uint32(b[off:]))
	}
	table, count, names := u32(header), u32(header+4), u32(header+16)
	end := len(b)
	if names > table {
		end = min(end, names) // the names come behind the table
	}
	room := 0
	if table >= header+information && table < end {
		room = (end - table) / entry
	}
	lost := max(0, count-room)
	count -= lost
	binary.LittleEndian.PutUint32(b[header+4:], uint32(count))
	left := len(b) // for all names together
	for at := table + name; count > 0; at, count = at+entry, count-1 {
		off, size := names+u32(at), 2*u32(at+4)
		if off+size > len(b) || size > left {
			clear(b[at+4 : at+8])
			lost++
			continue
		}
		left -= size
	}
	return lost
}
