// Package filelock lets one process at a time claim something, such as the
// tunnel of a configuration directory. It never waits.
package filelock

import (
	"errors"
	"os"
)

// ErrHeld says that somebody else holds the lock.
var ErrHeld = errors.New("filelock: held by another process")

// Try takes the lock on the file at path, creating it, or fails at once. The
// lock ends with release, or with the process.
func Try(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := try(f); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
