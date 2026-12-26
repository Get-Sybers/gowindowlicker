package fuzzfile

import "testing"

func TestPatch(t *testing.T) {
	file := []byte("0123456789")
	cases := []struct{ name, changes, want string }{
		{"none", "", "0123456789"},
		{"one byte", "\x00\x03\x00\x00x", "012x456789"},
		{"four bytes", "\x02\x01\x00\x00wxyz", "0wxyz56789"},
		{"two changes", "\x00\x00\x00\x00a\x01\x04\x00\x00bc", "a123bc6789"},
		{"offset beyond the end wraps", "\x00\x0c\x00\x00x", "01x3456789"},
		{"runs into the end", "\x02\x08\x00\x00wxyz", "01234567wx"},
		{"cut short", "\x03\x02\x00\x00ab", "01ab456789"},
		{"no room for an offset", "\x03\x02\x00", "0123456789"},
		{"the end of the file", "\x00\x03\x00\x00x\x03\x06\x00\x00", "012x45"},
	}
	for _, c := range cases {
		if got := string(Patch(file, []byte(c.changes))); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	for changes, want := range map[string]string{
		"\x00\x01\x00\x00x":  "01x3456789", // the second byte of the first part
		"\x00\x02\x00\x00x":  "0123456x89", // the first of the second
		"\x01\x01\x00\x00xy": "01x3456789", // no change leaves its part
		"\x00\x05\x00\x00x":  "0x23456789", // five bytes in both together: from the start again
		"\x00\x03\x00\x00":   "01234567",   // ends in the second part
	} {
		if got := string(Patch(file, []byte(changes), [2]int{1, 3}, [2]int{7, 10})); got != want {
			t.Errorf("in parts, %x: %q, want %q", changes, got, want)
		}
	}
	if string(file) != "0123456789" {
		t.Error("the file itself was changed")
	}
	if got := Patch(nil, []byte("\x00\x00\x00\x00a")); len(got) != 0 {
		t.Errorf("an empty file became %q", got)
	}
}

func TestChange(t *testing.T) {
	file := make([]byte, 0x20000)
	changes := append(Change(0x10203, 1, 2, 3, 4, 5, 6, 7, 8), Change(5, 9)...)
	got := Patch(file, changes)
	if string(got[0x10203:0x1020B]) != "\x01\x02\x03\x04\x05\x06\x07\x08" || got[5] != 9 {
		t.Errorf("changes %x are not where they belong", changes)
	}
	if got := Patch(file, Change(0x10203)); len(got) != 0x10203 {
		t.Errorf("the file has %d bytes, and was to end at %d", len(got), 0x10203)
	}
}
