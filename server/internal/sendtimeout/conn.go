// Package sendtimeout ends responses that the client no longer accepts
// (server.send_timeout_sec). Such a client otherwise holds the connection to
// the upstream for as long as it likes. A response that moves on is not
// limited, however long it takes.
package sendtimeout

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// ErrStalled is the error of a write for which the client accepted no data
// within the timeout.
var ErrStalled = errors.New("the client accepted no data within server.send_timeout_sec")

// Listener returns ln with connections from Conn.
func Listener(ln net.Listener, timeout time.Duration) net.Listener {
	if timeout <= 0 {
		return ln
	}
	return &listener{Listener: ln, timeout: timeout}
}

type listener struct {
	net.Listener
	timeout time.Duration
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Conn(c, l.timeout), nil
}

// Conn returns c with a write timeout that starts again whenever the peer
// accepts data. TLS belongs on top of it: a TLS connection cannot go on after
// a write that timed out half way, a TCP connection can.
func Conn(c net.Conn, timeout time.Duration) net.Conn {
	if timeout <= 0 {
		return c
	}
	limited := &conn{Conn: c, timeout: timeout}
	if half, ok := c.(halfCloser); ok {
		return &halfCloseConn{conn: limited, half: half}
	}
	return limited
}

type halfCloser interface{ CloseWrite() error }

type halfCloseConn struct {
	*conn
	half halfCloser
}

func (c *halfCloseConn) CloseWrite() error { return c.half.CloseWrite() }

type conn struct {
	net.Conn
	timeout time.Duration

	// mu keeps limit and the deadline of Conn in step.
	mu sync.Mutex
	// limit is the write deadline that the server set, zero for none.
	limit time.Time
}

func (c *conn) SetDeadline(t time.Time) error {
	if err := c.Conn.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

func (c *conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.limit = t
	return c.arm()
}

// arm sets the deadline of the next step of a write. c.mu is held.
func (c *conn) arm() error {
	deadline := time.Now().Add(c.timeout)
	if !c.limit.IsZero() && c.limit.Before(deadline) {
		deadline = c.limit
	}
	return c.Conn.SetWriteDeadline(deadline)
}

func (c *conn) limitReached() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.limit.IsZero() && !time.Now().Before(c.limit)
}

func (c *conn) Write(p []byte) (int, error) {
	written := 0
	for {
		c.mu.Lock()
		err := c.arm()
		c.mu.Unlock()
		if err != nil {
			return written, err
		}
		n, err := c.Conn.Write(p[written:])
		written += n
		if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) || c.limitReached() {
			return written, err
		}
		if n == 0 {
			return written, ErrStalled
		}
	}
}
