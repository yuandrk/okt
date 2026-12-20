//go:build !unix

package auth

import (
	"io/fs"
	"os"
)

func openProfileFile(path string) (*os.File, error) { return os.Open(path) }

// dirSafe only checks the type: POSIX owner and mode bits do not apply here.
func dirSafe(fi fs.FileInfo) bool { return fi.IsDir() }
