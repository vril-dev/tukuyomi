// Package spool holds request and response bodies that are read before they are
// passed on. A small body stays in memory, a larger one goes to a temporary
// file, so that neither many bodies nor a large one take the memory of the
// Gateway.
package spool

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"

	"tukuyomi/internal/runtimefiles"
)

const (
	// MemoryBytes is the largest body that stays in memory.
	MemoryBytes = 256 << 10
	// TotalFileBytes bounds the temporary files of all bodies together.
	TotalFileBytes = 1 << 30

	chunkBytes = 64 << 10
)

// ErrFull reports that a body needs more temporary file space than there is:
// the files of all bodies reached TotalFileBytes, or none can be written.
var ErrFull = errors.New("no space in temporary files for a request or response body")

// ErrWrite reports that a temporary file could not be written on, such as on a
// full disk. What was read is lost.
var ErrWrite = errors.New("write temporary file for a request or response body")

var (
	fileBytes      atomic.Int64
	fileBytesLimit int64 = TotalFileBytes
	createFile           = func() (*os.File, error) { return runtimefiles.CreateTempFile("body-*") }
)

// Buffer is a body that was read. Close it when nothing reads it any more.
type Buffer struct {
	// mu is for Close, which may run while a transport still reads.
	mu   sync.Mutex
	mem  []byte
	file *os.File
	size int64
}

// Read reads r until its end or until the buffer holds limit bytes. more
// reports that r was not read to its end. With ErrFull, the buffer holds what
// was read before and r can still be read on.
func Read(r io.Reader, limit int64) (b *Buffer, more bool, err error) {
	b = &Buffer{}
	var chunk []byte
	for b.size < limit {
		if b.file == nil && b.size >= MemoryBytes {
			if err := b.toFile(); err != nil {
				return b, true, err
			}
		}
		if chunk == nil {
			chunk = make([]byte, chunkBytes)
		}
		want := min(limit-b.size, int64(len(chunk)))
		if b.file != nil {
			if fileBytes.Add(want) > fileBytesLimit {
				fileBytes.Add(-want)
				return b, true, ErrFull
			}
		} else {
			want = min(want, MemoryBytes-b.size)
		}
		n, readErr := r.Read(chunk[:want])
		if b.file == nil {
			b.mem = append(b.mem, chunk[:n]...)
		} else {
			fileBytes.Add(int64(n) - want)
			if _, err := b.file.Write(chunk[:n]); err != nil {
				fileBytes.Add(-int64(n))
				return b, true, fmt.Errorf("%w: %w", ErrWrite, err)
			}
		}
		b.size += int64(n)
		if readErr == io.EOF {
			return b, false, nil
		}
		if readErr != nil {
			return b, true, readErr
		}
	}
	return b, true, nil
}

func (b *Buffer) toFile() error {
	if fileBytes.Add(b.size) > fileBytesLimit {
		fileBytes.Add(-b.size)
		return ErrFull
	}
	file, err := createFile()
	if err == nil {
		if _, err = file.Write(b.mem); err != nil {
			_ = file.Close()
		}
	}
	if err != nil {
		fileBytes.Add(-b.size)
		return fmt.Errorf("%w: %w", ErrFull, err)
	}
	b.file, b.mem = file, nil
	return nil
}

// Size returns the number of bytes in the buffer.
func (b *Buffer) Size() int64 {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.size
}

// Reader returns a new reader of the whole buffer.
func (b *Buffer) Reader() io.Reader {
	if b == nil {
		return bytes.NewReader(nil)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.file != nil {
		return io.NewSectionReader(b.file, 0, b.size)
	}
	return bytes.NewReader(b.mem)
}

// Close frees the temporary file. A second call does nothing.
func (b *Buffer) Close() error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.file == nil {
		return nil
	}
	file := b.file
	fileBytes.Add(-b.size)
	b.file, b.size = nil, 0
	return file.Close()
}
