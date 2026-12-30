package runtimefiles

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// A runtime directory belongs to the user the runtime runs as, and that user
// can replace any entry in it with a link at any moment. The Gateway usually
// works there as root, so the functions below never resolve a path outside the
// directory: they go through an os.Root, which refuses links that leave it.

func openDir(dir string, create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	return os.OpenRoot(dir)
}

func relativeTo(dir, path string) (string, error) {
	rel, err := filepath.Rel(dir, path)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%q is not inside %q", path, dir)
	}
	return rel, nil
}

// MkdirAll creates path, which must be inside dir, and any missing parents.
func MkdirAll(dir, path string, perm os.FileMode) error {
	rel, err := relativeTo(dir, path)
	if err != nil {
		return err
	}
	root, err := openDir(dir, true)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.MkdirAll(rel, perm)
}

// WriteFile writes path, which must be inside dir, through a new file that
// then replaces the old one, so a link left at path is replaced and not
// followed.
func WriteFile(dir, path string, data []byte, perm os.FileMode, uid, gid int) error {
	rel, err := relativeTo(dir, path)
	if err != nil {
		return err
	}
	root, err := openDir(dir, true)
	if err != nil {
		return err
	}
	defer root.Close()
	tmp := filepath.Join(filepath.Dir(rel), "."+filepath.Base(rel)+".tmp-"+strconv.FormatInt(time.Now().UTC().UnixNano(), 36))
	file, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = root.Remove(tmp)
		return err
	}
	// Publish only after the runtime user can read the replacement.
	if os.Geteuid() == 0 && (uid != 0 || gid != 0) {
		if err := file.Chown(uid, gid); err != nil {
			_ = file.Close()
			_ = root.Remove(tmp)
			return err
		}
	}
	if err := file.Close(); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, rel); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

// OpenAppend opens path, which must be inside dir, for appending and creates
// it when missing.
func OpenAppend(dir, path string, perm os.FileMode) (*os.File, error) {
	rel, err := relativeTo(dir, path)
	if err != nil {
		return nil, err
	}
	root, err := openDir(dir, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// As in ReadTail: a pipe left at path must not hold the caller.
	file, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_APPEND|syscall.O_NONBLOCK, perm)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%q is not a regular file", path)
	}
	// Tighten an existing log without undoing a more restrictive umask. Only its
	// owner may do so, and a log that somebody else prepared is still usable.
	if err == nil && info.Mode().Perm()&^perm != 0 {
		if err = file.Chmod(info.Mode().Perm() & perm); errors.Is(err, os.ErrPermission) {
			err = nil
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

// ReadTail returns the last limit bytes of path, which must be inside dir. It
// opens the file without waiting and refuses anything that is not a regular
// file, so a pipe left at path cannot hold the reader.
func ReadTail(dir, path string, limit int64) ([]byte, error) {
	rel, err := relativeTo(dir, path)
	if err != nil {
		return nil, err
	}
	root, err := openDir(dir, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	offset := max(info.Size()-limit, 0)
	body := make([]byte, info.Size()-offset)
	n, err := file.ReadAt(body, offset)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return body[:n], nil
}

// ReadDir lists path, which must be inside dir.
func ReadDir(dir, path string) ([]fs.DirEntry, error) {
	rel, err := relativeTo(dir, path)
	if err != nil {
		return nil, err
	}
	root, err := openDir(dir, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return fs.ReadDir(root.FS(), filepath.ToSlash(rel))
}

// Remove removes path, which must be inside dir.
func Remove(dir, path string) error {
	rel, err := relativeTo(dir, path)
	if err != nil {
		return err
	}
	root, err := openDir(dir, false)
	if err != nil {
		return err
	}
	defer root.Close()
	return root.Remove(rel)
}

// ChownTree changes the owner of dir and of everything below it. Links are
// changed themselves, never what they point to.
func ChownTree(dir string, uid, gid int) error {
	root, err := openDir(dir, false)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return root.Lchown(name, uid, gid)
	})
}
