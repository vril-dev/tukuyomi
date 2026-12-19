package runtimefiles

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func ValidDirectoryName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

func ValidateChildDir(root, name, dir string) error {
	if !ValidDirectoryName(name) || filepath.Dir(dir) != filepath.Clean(root) || filepath.Base(dir) != name {
		return fmt.Errorf("directory %q must be a direct child of %q", name, root)
	}
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%q must be a directory", dir)
	}
	return nil
}
