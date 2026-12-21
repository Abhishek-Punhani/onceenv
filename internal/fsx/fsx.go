// Package fsx has the crash-safe file helpers used for everything onceenv writes.
package fsx

import (
	"os"
	"path/filepath"
	"runtime"
)

// WriteAtomic replaces path so that a crash at any moment leaves either the old
// file or the new one, never a partial one: write a temporary file in the same
// directory, fsync it, rename it over the target, then fsync the directory.
func WriteAtomic(path string, data []byte, perm os.FileMode) (err error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".onceenv-tmp-*") // created with 0600
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Chmod(perm); err != nil && runtime.GOOS != "windows" {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if runtime.GOOS != "windows" { // Windows cannot fsync a directory handle
		if d, e := os.Open(dir); e == nil {
			err = d.Sync()
			d.Close()
		}
	}
	return err
}
