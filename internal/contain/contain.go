// Package contain keeps a panic in a parser to the file that set it off.
//
// All parsers share one process, and most stand on a library that takes what a file
// says as it is. A file that is known to break one is refused before, and the fuzz
// tests call the parsers without this package, so that they find the next. Until
// then such a file fails alone, and the rest of the evidence is read. Go ends the
// program itself when the memory or a stack is exhausted; nothing helps there.
package contain

import (
	"fmt"
	"os"
	"runtime/debug"
)

// Broken is the error that a panic becomes.
type Broken struct{ Panic any }

func (b *Broken) Error() string { return fmt.Sprintf("its parser broke: %v", b.Panic) }

// Call runs f and gives a panic in it as a *Broken. Where it happened goes to stderr.
func Call(f func() error) (err error) {
	// SQLite here is C turned into Go, which can read from any address when it goes
	// wrong. Go ends the program for that, unless it is told to panic.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintf(os.Stderr, "%v\n%s", p, debug.Stack())
			err = &Broken{p}
		}
	}()
	return f()
}

// Keep asks check whether a file is one for the parser. One that breaks it is kept:
// it breaks the parser as well then, and is counted and named as failed.
func Keep(check func() bool) (keep bool) {
	if Call(func() error { keep = check(); return nil }) != nil {
		return true
	}
	return keep
}
