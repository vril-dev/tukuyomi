package spool

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"
)

func useTempDir(t *testing.T, limit int64) {
	t.Helper()
	dir := t.TempDir()
	prevCreate, prevLimit := createFile, fileBytesLimit
	createFile = func() (*os.File, error) {
		f, err := os.CreateTemp(dir, "")
		if err == nil {
			err = os.Remove(f.Name())
		}
		return f, err
	}
	fileBytesLimit = limit
	t.Cleanup(func() {
		createFile, fileBytesLimit = prevCreate, prevLimit
		if got := fileBytes.Load(); got != 0 {
			t.Errorf("%d bytes of temporary files are still counted", got)
		}
	})
}

func TestReadKeepsSmallBodiesInMemoryAndLargeOnesInAFile(t *testing.T) {
	useTempDir(t, TotalFileBytes)
	for _, size := range []int{0, 1, MemoryBytes - 1, MemoryBytes, MemoryBytes + 1, 3*MemoryBytes + 17} {
		want := bytes.Repeat([]byte("0123456789abcdef"), size/16+1)[:size]
		b, more, err := Read(iotest.HalfReader(bytes.NewReader(want)), 1<<30)
		if err != nil || more || b.Size() != int64(size) {
			t.Fatalf("size %d: got %d more=%v err=%v", size, b.Size(), more, err)
		}
		if inFile := b.file != nil; inFile != (size >= MemoryBytes) {
			t.Fatalf("size %d: in a file: %v", size, inFile)
		}
		for i := 0; i < 2; i++ {
			if got, err := io.ReadAll(b.Reader()); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("size %d, reader %d: %d bytes, err=%v", size, i, len(got), err)
			}
		}
		if size > MemoryBytes && fileBytes.Load() != int64(size) {
			t.Fatalf("size %d: counted %d", size, fileBytes.Load())
		}
		_ = b.Close()
		_ = b.Close()
	}
}

func TestReadStopsAtLimitsAndErrors(t *testing.T) {
	const total = 2 * MemoryBytes
	useTempDir(t, total)
	rest := func(b *Buffer, r io.Reader) int {
		got, err := io.ReadAll(io.MultiReader(b.Reader(), r))
		if err != nil {
			t.Fatal(err)
		}
		return len(got)
	}

	src := strings.NewReader(strings.Repeat("x", 1000))
	b, more, err := Read(src, 100)
	if err != nil || !more || b.Size() != 100 || rest(b, src) != 1000 {
		t.Fatalf("limit: size=%d more=%v err=%v", b.Size(), more, err)
	}
	_ = b.Close()

	// The body goes on after what fits into the files.
	src = strings.NewReader(strings.Repeat("x", 5*MemoryBytes))
	b, more, err = Read(src, 1<<30)
	if !errors.Is(err, ErrFull) || !more || b.Size() > total || rest(b, src) != 5*MemoryBytes {
		t.Fatalf("total: size=%d more=%v err=%v", b.Size(), more, err)
	}
	_ = b.Close()

	broken := errors.New("broken")
	b, _, err = Read(io.MultiReader(strings.NewReader(strings.Repeat("x", MemoryBytes+9)), iotest.ErrReader(broken)), 1<<30)
	if !errors.Is(err, broken) {
		t.Fatalf("source error: %v", err)
	}
	_ = b.Close()
}

func TestReadReportsAFileThatCannotBeWritten(t *testing.T) {
	useTempDir(t, TotalFileBytes)
	var file *os.File
	create := createFile
	createFile = func() (*os.File, error) {
		var err error
		file, err = create()
		return file, err
	}
	// The disk fills up after the first part of the body.
	src := io.MultiReader(strings.NewReader(strings.Repeat("x", MemoryBytes+9)), readerFunc(func(p []byte) (int, error) {
		_ = file.Close()
		return len(p), nil
	}))
	b, more, err := Read(src, 1<<30)
	if !errors.Is(err, ErrWrite) || errors.Is(err, ErrFull) || !more {
		t.Fatalf("more=%v err=%v", more, err)
	}
	_ = b.Close()
	if fileBytes.Load() != 0 {
		t.Fatalf("counted %d after the close", fileBytes.Load())
	}
}

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
