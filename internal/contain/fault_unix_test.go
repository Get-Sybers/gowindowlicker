//go:build unix

package contain

import (
	"errors"
	"syscall"
	"testing"
)

// Memory that nobody may read, as SQLite would meet it.
func TestCallContainsAFault(t *testing.T) {
	page, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_NONE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = syscall.Munmap(page) }()
	var broken *Broken
	if err := Call(func() error {
		if page[0] == 0 {
			return nil
		}
		return errors.New("it was read")
	}); !errors.As(err, &broken) {
		t.Errorf("the fault came out as %v", err)
	}
}
