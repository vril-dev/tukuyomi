package sendtimeout

import (
	"net/http"
	"sync"
	"time"
)

// Handler serves next over HTTP/2 or HTTP/3, where a client can stop one
// response with flow control while its connection stays busy, so that Conn
// does not see it. A stalled write resets the stream. writeTimeout is the limit
// of the whole response that the server applies itself, 0 for none.
func Handler(next http.Handler, timeout, writeTimeout time.Duration) http.Handler {
	if timeout <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &responseWriter{ResponseWriter: w, timeout: timeout}
		defer sw.stop()
		next.ServeHTTP(sw, r)
		// The server still sends what it has buffered after this return.
		deadline := time.Now().Add(timeout)
		if writeTimeout <= 0 || deadline.Before(start.Add(writeTimeout)) {
			_ = http.NewResponseController(w).SetWriteDeadline(deadline)
		}
	})
}

// responseWriter watches the calls that wait for the client. One timer for each
// response is cheaper than a deadline for each write, which takes a round trip
// to the goroutine that serves the HTTP/2 connection.
type responseWriter struct {
	http.ResponseWriter
	timeout time.Duration

	mu      sync.Mutex
	timer   *time.Timer
	waiting time.Time // start of the current call, zero between calls
	stalled bool
	stopped bool
}

func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) Write(p []byte) (int, error) {
	w.begin()
	n, err := w.ResponseWriter.Write(p)
	return n, w.end(err)
}

func (w *responseWriter) Flush() { _ = w.FlushError() }

func (w *responseWriter) FlushError() error {
	w.begin()
	return w.end(http.NewResponseController(w.ResponseWriter).Flush())
}

func (w *responseWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *responseWriter) begin() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.waiting = time.Now()
	if w.timer == nil {
		w.timer = time.AfterFunc(w.timeout, w.check)
	}
}

func (w *responseWriter) end(err error) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.waiting = time.Time{}
	if err != nil && w.stalled {
		return ErrStalled
	}
	return err
}

func (w *responseWriter) check() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopped {
		return
	}
	left := w.timeout
	if !w.waiting.IsZero() {
		left -= time.Since(w.waiting)
	}
	if left > 0 {
		w.timer.Reset(left)
		return
	}
	w.stalled = true
	// A deadline in the past ends the waiting call. HTTP/2 resets the stream.
	_ = http.NewResponseController(w.ResponseWriter).SetWriteDeadline(time.Unix(1, 0))
}

func (w *responseWriter) stop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopped = true
	if w.timer != nil {
		w.timer.Stop()
	}
}
