package shelllink

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// link builds a Unicode shell link with a local target and the five strings.
func link(target, name, rel, dir, args, icon string) []byte {
	b := make([]byte, 76)
	copy(b, "\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46")
	binary.LittleEndian.PutUint32(b[20:], 0xFF) // ID list, link info, all strings, Unicode
	b = append(b, 2, 0, 0, 0)                   // an ID list of the terminal ID only

	info := make([]byte, 0x24+17)
	put := func(off, v int) { binary.LittleEndian.PutUint32(info[off:], uint32(v)) }
	put(4, 0x24)
	put(8, 1)     // volume ID and local base path
	put(12, 0x24) // volume ID: 17 bytes, an empty label at 16
	put(0x24, 17)
	put(0x24+12, 16)
	put(16, 0x24+16) // ANSI base path and common suffix: the empty label's NUL
	put(24, 0x24+16)
	put(28, len(info)) // Unicode base path, at the end; no Unicode suffix
	info = append(append(info, utf16le(target)...), 0, 0)
	put(0, len(info))
	b = append(b, info...)

	for _, s := range []string{name, rel, dir, args, icon} {
		u := utf16le(s)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(u)/2))
		b = append(b, u...)
	}
	return b
}

func utf16le(s string) (b []byte) {
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// FuzzStrings: every string a link holds comes back as it was written, whatever
// its script and its length.
func FuzzStrings(f *testing.F) {
	f.Add(`C:\Windows\System32\cmd.exe`, "", `..\..\cmd.exe`, `C:\`, "/c calc", "shell32.dll", uint16(0))
	f.Add(`C:\Users\Zoë\Документы\報告.docx`, "Übersicht", `..\Документы`, `C:\Users\Zoë`, "😀", "é", uint16(0))
	// arguments pushed out of sight by spaces: more bytes than 16 bits count
	f.Add("cmd.exe", "invoice", "cmd.exe", `C:\`, "/c calc", "imageres.dll", uint16(40000))
	f.Fuzz(func(t *testing.T, target, name, rel, dir, args, icon string, spaces uint16) {
		args = strings.Repeat(" ", int(spaces)) + args
		for _, s := range []string{target, name, rel, dir, args, icon} {
			if !utf8.ValidString(s) || len(utf16le(s)) > 2*0xFFFF {
				return // no such string in a link
			}
		}
		target, _, _ = strings.Cut(target, "\x00")
		got, err := Read(link(target, name, rel, dir, args, icon))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct{ what, got, want string }{
			{"target", got.LinkInfo.LocalBasePathUnicode, target},
			{"name", got.StringData.NameString, name},
			{"relative path", got.StringData.RelativePath, rel},
			{"working directory", got.StringData.WorkingDir, dir},
			{"arguments", got.StringData.CommandLineArguments, args},
			{"icon", got.StringData.IconLocation, icon},
		} {
			if c.got != c.want {
				t.Errorf("%s: %q, want %q", c.what, c.got, c.want)
			}
		}
	})
}
