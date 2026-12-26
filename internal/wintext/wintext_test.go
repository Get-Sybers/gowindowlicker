package wintext

import (
	"math"
	"testing"
	"time"
)

func TestTime(t *testing.T) {
	cases := []struct {
		name string
		t    time.Time
		want string
	}{
		{"zero", time.Time{}, ""},
		{"utc", time.Date(2025, 3, 18, 5, 39, 30, 0, time.FixedZone("x", 3600)), "18.03.2025 04:39:30"},
		{"never", time.Unix(math.MaxInt64/10_000_000-11644473600, 0), ""},
	}
	for _, c := range cases {
		if got := Time(c.t, "02.01.2006 15:04:05"); got != c.want {
			t.Errorf("%s: Time = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestUTF16(t *testing.T) {
	cases := []struct{ name, in, all, z string }{
		{"empty", "", "", ""},
		{"ascii", "a\x00b\x00", "ab", "ab"},
		{"cyrillic", "\x14\x04", "Д", "Д"},
		{"surrogate pair", "\x3d\xd8\x00\xde", "😀", "😀"},
		{"half a pair", "\x3d\xd8", "\ufffd", "\ufffd"},
		{"terminated", "a\x00\x00\x00b\x00", "a\x00b", "a"},
		{"odd length", "a\x00b", "a", "a"},
	}
	for _, c := range cases {
		if got := UTF16([]byte(c.in)); got != c.all {
			t.Errorf("%s: UTF16 = %q, want %q", c.name, got, c.all)
		}
		if got := UTF16Z([]byte(c.in)); got != c.z {
			t.Errorf("%s: UTF16Z = %q, want %q", c.name, got, c.z)
		}
	}
}
