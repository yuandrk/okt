//go:build unix

package auth

import (
	"io/fs"
	"os"
	"syscall"
)

// openProfileFile opens without following a symlink and without blocking on
// a FIFO; the caller must still check the opened file with f.Stat.
func openProfileFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

// dirSafe reports whether fi is a user-owned directory that is not
// group- or world-writable.
func dirSafe(fi fs.FileInfo) bool {
	if !fi.IsDir() || fi.Mode().Perm()&0o022 != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
