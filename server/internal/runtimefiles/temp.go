package runtimefiles

import (
	"os"
	"path/filepath"
)

const TempDir = "data/tmp"

func MakeTempDir(pattern string) (string, error) {
	root := filepath.Clean(TempDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(root, pattern)
}

// CreateTempFile returns a new file in TempDir without a name, so its space is
// free again when it is closed or the process ends.
func CreateTempFile(pattern string) (*os.File, error) {
	root := filepath.Clean(TempDir)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(root, pattern)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(file.Name()); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}
