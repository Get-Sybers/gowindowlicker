// Package wintext turns what Windows artefacts store as times and UTF-16 into
// text a reader of the records can take back.
package wintext

import (
	"encoding/binary"
	"time"
	"unicode/utf16"

	"github.com/Get-Sybers/gopinfo/tstamp"
)

// Time renders t as UTC in a layout that tstamp does not have, or "" for a time that
// it has no text for.
func Time(t time.Time, layout string) string {
	if tstamp.RFC3339Nano(t) == "" {
		return ""
	}
	return t.UTC().Format(layout)
}

// UTF16 decodes little-endian UTF-16. An odd last byte is half a character and
// is left out.
func UTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u))
}

// UTF16Z decodes little-endian UTF-16 up to the first NUL, or all of it.
func UTF16Z(b []byte) string {
	for i := 0; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			return UTF16(b[:i])
		}
	}
	return UTF16(b)
}
