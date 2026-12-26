package contain

import (
	"errors"
	"strings"
	"testing"
)

func TestCall(t *testing.T) {
	failed := errors.New("it failed")
	if err := Call(func() error { return failed }); !errors.Is(err, failed) {
		t.Errorf("an error came out as %v", err)
	}
	if err := Call(func() error { return nil }); err != nil {
		t.Errorf("no error came out as %v", err)
	}
	for what, f := range map[string]func() error{
		"out of range": func() error { b := make([]byte, len(failed.Error())); return errors.New(string(b[100:])) },
		"nil pointer":  func() error { var b *Broken; return errors.New(b.Error()) },
		"a value":      func() error { panic("a value") },
	} {
		var broken *Broken
		if err := Call(f); !errors.As(err, &broken) || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestKeep(t *testing.T) {
	for _, tc := range []struct {
		check func() bool
		want  bool
	}{
		{func() bool { return true }, true},
		{func() bool { return false }, false},
		{func() bool { panic("a hostile file") }, true},
	} {
		if got := Keep(tc.check); got != tc.want {
			t.Errorf("keep = %v, want %v", got, tc.want)
		}
	}
}
