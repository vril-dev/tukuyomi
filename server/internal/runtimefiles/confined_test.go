package runtimefiles

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestWriteFileReplacesLinkAndKeepsItsTarget(t *testing.T) {
	dir, outside := filepath.Join(t.TempDir(), "runtime"), filepath.Join(t.TempDir(), "victim")
	writeTestFile(t, outside, "keep")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "php-fpm.conf")
	if err := os.Symlink(outside, target); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(dir, target, []byte("new"), 0o644, 0, 0); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if info, err := os.Lstat(target); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("target should be a regular file: %v %v", info, err)
	}
	if got := readTestFile(t, target); got != "new" {
		t.Fatalf("target=%q", got)
	}
	if got := readTestFile(t, outside); got != "keep" {
		t.Fatalf("link target was written: %q", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v %v", entries, err)
	}
}

func TestWriteFileCreatesMissingFileAndRefusesPathsOutsideDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtime")
	if err := WriteFile(dir, filepath.Join(dir, "process.json"), []byte("{}"), 0o644, 0, 0); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if got := readTestFile(t, filepath.Join(dir, "process.json")); got != "{}" {
		t.Fatalf("content=%q", got)
	}
	for _, path := range []string{filepath.Join(dir, "..", "escape"), filepath.Join(filepath.Dir(dir), "other")} {
		if err := WriteFile(dir, path, []byte("x"), 0o644, 0, 0); err == nil {
			t.Errorf("WriteFile accepted %q", path)
		}
	}
}

func TestFileOperationsRefuseLinkedDirectory(t *testing.T) {
	base := t.TempDir()
	dir, outside := filepath.Join(base, "runtime"), filepath.Join(base, "outside")
	writeTestFile(t, filepath.Join(outside, "stale.conf"), "keep")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "pools")); err != nil {
		t.Fatal(err)
	}
	pool := filepath.Join(dir, "pools", "app.conf")
	if err := WriteFile(dir, pool, []byte("x"), 0o644, 0, 0); err == nil {
		t.Error("WriteFile followed a linked directory")
	}
	if err := MkdirAll(dir, filepath.Join(dir, "pools", "sub"), 0o755); err == nil {
		t.Error("MkdirAll followed a linked directory")
	}
	if file, err := OpenAppend(dir, pool, 0o644); err == nil {
		_ = file.Close()
		t.Error("OpenAppend followed a linked directory")
	}
	if _, err := ReadDir(dir, filepath.Join(dir, "pools")); err == nil {
		t.Error("ReadDir followed a linked directory")
	}
	if err := Remove(dir, filepath.Join(dir, "pools", "stale.conf")); err == nil {
		t.Error("Remove followed a linked directory")
	}
	entries, err := os.ReadDir(outside)
	if err != nil || len(entries) != 1 || readTestFile(t, filepath.Join(outside, "stale.conf")) != "keep" {
		t.Fatalf("outside directory changed: %v %v", entries, err)
	}
}

func TestOpenAppendRefusesLinkOutOfDirectory(t *testing.T) {
	base := t.TempDir()
	dir, victim := filepath.Join(base, "runtime"), filepath.Join(base, "victim")
	writeTestFile(t, victim, "keep")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "supervisor.log")
	if err := os.Symlink(victim, log); err != nil {
		t.Fatal(err)
	}
	if file, err := OpenAppend(dir, log, 0o644); err == nil {
		_ = file.Close()
		t.Fatal("OpenAppend followed a link out of the directory")
	}
	if got := readTestFile(t, victim); got != "keep" {
		t.Fatalf("victim=%q", got)
	}
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"one\n", "two\n"} {
		file, err := OpenAppend(dir, log, 0o644)
		if err != nil {
			t.Fatalf("OpenAppend: %v", err)
		}
		if _, err := file.WriteString(line); err != nil {
			t.Fatal(err)
		}
		_ = file.Close()
	}
	if got := readTestFile(t, log); got != "one\ntwo\n" {
		t.Fatalf("log=%q", got)
	}
}

func TestReadDirAndRemove(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtime")
	writeTestFile(t, filepath.Join(dir, "pools", "a.conf"), "a")
	writeTestFile(t, filepath.Join(dir, "pools", "b.conf"), "b")
	entries, err := ReadDir(dir, filepath.Join(dir, "pools"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("ReadDir: %v %v", entries, err)
	}
	if err := Remove(dir, filepath.Join(dir, "pools", "a.conf")); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "pools", "a.conf")); !os.IsNotExist(err) {
		t.Fatalf("a.conf still exists: %v", err)
	}
}

// otherGroup returns a group the test process may hand files to.
func otherGroup(t *testing.T) int {
	t.Helper()
	if os.Geteuid() == 0 {
		return 65534
	}
	groups, _ := os.Getgroups()
	for _, group := range groups {
		if group != os.Getegid() {
			return group
		}
	}
	t.Skip("needs a supplementary group to hand files to")
	return 0
}

func groupOf(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Gid)
}

func TestChownTreeChangesTheTreeAndLinksButNotTheirTargets(t *testing.T) {
	group := otherGroup(t)
	base := t.TempDir()
	dir, outside := filepath.Join(base, "runtime"), filepath.Join(base, "outside")
	writeTestFile(t, filepath.Join(dir, "pools", "app.conf"), "x")
	writeTestFile(t, outside, "x")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if err := ChownTree(dir, os.Geteuid(), group); err != nil {
		t.Fatalf("ChownTree: %v", err)
	}
	for _, path := range []string{dir, filepath.Join(dir, "pools"), filepath.Join(dir, "pools", "app.conf"), link} {
		if got := groupOf(t, path); got != group {
			t.Errorf("%s group=%d want %d", path, got, group)
		}
	}
	if got := groupOf(t, outside); got == group {
		t.Errorf("link target outside the directory was changed")
	}
}

// The user the runtime runs as can swap a directory for a link while the walk
// is in progress. A walk that resolves paths again for every file would then
// change files outside the directory.
func TestChownTreeStaysInsideDirectoryWhileADirectoryIsSwapped(t *testing.T) {
	group := otherGroup(t)
	base := t.TempDir()
	dir, outside := filepath.Join(base, "runtime"), filepath.Join(base, "outside")
	sub, parked := filepath.Join(dir, "sub"), filepath.Join(dir, "sub.parked")
	for i := 0; i < 300; i++ {
		name := fmt.Sprintf("f%03d", i)
		writeTestFile(t, filepath.Join(sub, name), "x")
		writeTestFile(t, filepath.Join(outside, name), "x")
	}
	var stop atomic.Bool
	swapped := make(chan struct{})
	go func() {
		defer close(swapped)
		for !stop.Load() {
			_ = os.Rename(sub, parked)
			_ = os.Symlink(outside, sub)
			// Keep the link in place long enough for a walk to use it.
			for end := time.Now().Add(60 * time.Microsecond); time.Now().Before(end); {
			}
			_ = os.Remove(sub)
			_ = os.Rename(parked, sub)
			time.Sleep(20 * time.Microsecond)
		}
	}()
	for i := 0; i < 2000; i++ {
		_ = ChownTree(dir, os.Geteuid(), group)
	}
	stop.Store(true)
	<-swapped
	entries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if got := groupOf(t, filepath.Join(outside, entry.Name())); got == group {
			t.Fatalf("%s outside the directory was changed", entry.Name())
		}
	}
}

func TestReadTailRefusesLinkOutOfDirectory(t *testing.T) {
	base := t.TempDir()
	dir, secret := filepath.Join(base, "runtime"), filepath.Join(base, "secret")
	writeTestFile(t, secret, "SECRET\n")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "supervisor.log")
	if err := os.Symlink(secret, log); err != nil {
		t.Fatal(err)
	}
	if body, err := ReadTail(dir, log, 1024); err == nil {
		t.Fatalf("ReadTail followed a link out of the directory: %q", body)
	}
	if _, err := ReadTail(dir, filepath.Join(base, "secret"), 1024); err == nil {
		t.Error("ReadTail accepted a path outside the directory")
	}
}

func TestReadTailReturnsLastBytes(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "supervisor.log")
	writeTestFile(t, log, "0123456789")
	for _, tc := range []struct {
		limit int64
		want  string
	}{{4, "6789"}, {10, "0123456789"}, {1024, "0123456789"}} {
		body, err := ReadTail(dir, log, tc.limit)
		if err != nil || string(body) != tc.want {
			t.Errorf("ReadTail(limit=%d)=%q, %v; want %q", tc.limit, body, err, tc.want)
		}
	}
	writeTestFile(t, log, "")
	if body, err := ReadTail(dir, log, 4); err != nil || len(body) != 0 {
		t.Errorf("ReadTail of an empty file=%q, %v", body, err)
	}
	if _, err := ReadTail(dir, filepath.Join(dir, "missing.log"), 4); !os.IsNotExist(err) {
		t.Errorf("ReadTail of a missing file: %v", err)
	}
}

func TestReadTailRefusesPipe(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "supervisor.log")
	if err := syscall.Mkfifo(log, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadTail(dir, log, 1024)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ReadTail read a pipe")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadTail waits for a writer on a pipe")
	}
}

// Nobody reads the pipe: opening it for writing must not wait for a reader.
func TestOpenAppendRefusesPipe(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "supervisor.log")
	if err := syscall.Mkfifo(log, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		file, err := OpenAppend(dir, log, 0o644)
		if err == nil {
			_ = file.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a pipe was opened as the log")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("opening the log waits for a reader of the pipe")
	}
}
