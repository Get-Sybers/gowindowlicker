// Package fuzzfile is what the fuzz tests of the parsers share: small inputs that
// stand for large files, and the promise that every record keeps.
package fuzzfile

import (
	"bytes"
	"encoding/json"
	"math/bits"
	"testing"
)

// Patch returns a copy of file with changes written over it. A change is one
// byte, whose low two bits make it 1, 2, 4 or 8 bytes long, three bytes of
// offset (little-endian), and what is written there. With parts, each from one
// offset up to another, only they change, and the offset counts through them.
// An offset beyond the end starts over. A change that has nothing to write, as
// only the last one can be, cuts the file off at its offset.
//
// Go shrinks every input that reaches new code before it goes on, and that takes
// the square of the input's length: with a file of some KB as the input a run
// does little else. The few bytes that change a valid file are shrunk at once,
// and damage to a file that is otherwise in order is what reaches the depths.
func Patch(file, changes []byte, parts ...[2]int) []byte {
	out := append([]byte(nil), file...)
	if len(parts) == 0 {
		parts = [][2]int{{0, len(file)}}
	}
	size := 0
	for _, p := range parts {
		size += p[1] - p[0]
	}
	for len(changes) >= 4 && size > 0 {
		n := 1 << (changes[0] & 3)
		off := (int(changes[1]) | int(changes[2])<<8 | int(changes[3])<<16) % size
		changes = changes[4:]
		n = min(n, len(changes))
		for _, p := range parts {
			if off < p[1]-p[0] {
				if n == 0 {
					return out[:p[0]+off]
				}
				copy(out[p[0]+off:p[1]], changes[:n])
				break
			}
			off -= p[1] - p[0]
		}
		changes = changes[n:]
	}
	return out
}

// Change encodes one change for Patch: v, of 1, 2, 4 or 8 bytes, at off, or with
// no v the end of the file there.
func Change(off int, v ...byte) []byte {
	return append([]byte{byte(bits.Len(uint(len(v) / 2))), byte(off), byte(off >> 8), byte(off >> 16)}, v...)
}

// CheckJSON holds a record to what every record promises: the line it makes is
// JSON, and whoever reads it gets a record that makes the same line. A text in a
// code page nobody can know is not UTF-8; JSON holds a replacement character for
// it, and that one stays.
func CheckJSON[T any](t testing.TB, rec *T) {
	t.Helper()
	line, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var back T
	if err := json.Unmarshal(line, &back); err != nil {
		t.Fatal(err)
	}
	if again, err := json.Marshal(&back); err != nil || !bytes.Equal(line, again) {
		t.Errorf("%s reads back as %s (%v)", line, again, err)
	}
}
