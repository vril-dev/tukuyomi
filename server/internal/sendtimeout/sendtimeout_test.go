package sendtimeout

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

const testTimeout = 200 * time.Millisecond

// A peer that takes a little at a time gets everything, although the whole
// write takes longer than the timeout. A peer that stops ends the write.
func TestConnLimitsTheTimeWithoutProgress(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	c := Conn(server, testTimeout)
	const parts = 6
	go func() {
		buf := make([]byte, 10)
		for i := 0; i < parts; i++ {
			time.Sleep(testTimeout / 2)
			_, _ = io.ReadFull(client, buf)
		}
	}()
	start := time.Now()
	if n, err := c.Write(make([]byte, 10*parts)); err != nil || n != 10*parts {
		t.Fatalf("slow peer: n=%d err=%v", n, err)
	}
	if took := time.Since(start); took < 2*testTimeout {
		t.Fatalf("the write took %v, too short to show anything", took)
	}
	start = time.Now()
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrStalled) {
		t.Fatalf("stopped peer: err=%v want ErrStalled", err)
	}
	if took := time.Since(start); took < testTimeout || took > 5*testTimeout {
		t.Fatalf("stopped peer: ended after %v", took)
	}
}

func TestConnKeepsTheDeadlineOfTheServer(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	c := Conn(server, time.Hour)
	if err := c.SetWriteDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, ErrStalled) {
		t.Fatalf("deadline of the server: err=%v", err)
	}
	// A deadline set during a write ends it, as Shutdown and hijacking need.
	_ = c.SetDeadline(time.Time{})
	time.AfterFunc(50*time.Millisecond, func() { _ = c.SetWriteDeadline(time.Unix(1, 0)) })
	done := make(chan error, 1)
	go func() { _, err := c.Write([]byte("x")); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("deadline during a write: err=%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a deadline during a write did not end it")
	}
}

func TestConnKeepsCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := Listener(ln, testTimeout).Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.(halfCloser).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("client read after CloseWrite: %v want EOF", err)
	}
	pipe, _ := net.Pipe()
	defer pipe.Close()
	if _, ok := Conn(pipe, testTimeout).(halfCloser); ok {
		t.Fatal("a connection without CloseWrite got one")
	}
}

// An HTTP/2 client can stop a stream with flow control while the connection
// goes on, and can leave the handler with a buffered rest.
func TestHandlerResetsStalledHTTP2Streams(t *testing.T) {
	result := make(chan error, 4)
	mux := http.NewServeMux()
	mux.HandleFunc("/endless", func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 32<<10)
		for {
			if _, err := w.Write(buf); err != nil {
				result <- err
				return
			}
		}
	})
	mux.HandleFunc("/idle", func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 3; i++ {
			_, _ = io.WriteString(w, "event\n")
			if err := http.NewResponseController(w).Flush(); err != nil {
				result <- err
				return
			}
			time.Sleep(2 * testTimeout)
		}
		result <- nil
	})
	srv := httptest.NewUnstartedServer(Handler(mux, testTimeout, 0))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	client := &http.Client{Transport: &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	wait := func(what string) error {
		select {
		case err := <-result:
			return err
		case <-time.After(20 * testTimeout):
			t.Fatalf("%s: the handler did not end", what)
			return nil
		}
	}

	stalled, err := client.Get(srv.URL + "/endless")
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Body.Close()
	if err := wait("stalled stream"); !errors.Is(err, ErrStalled) {
		t.Fatalf("stalled stream: err=%v want ErrStalled", err)
	}

	// The connection still serves other streams, and pauses of the handler
	// itself do not count.
	events, err := client.Get(srv.URL + "/idle")
	if err != nil {
		t.Fatal(err)
	}
	defer events.Body.Close()
	body, err := io.ReadAll(events.Body)
	if err != nil || string(body) != "event\nevent\nevent\n" {
		t.Fatalf("event stream: body=%q err=%v", body, err)
	}
	if err := wait("event stream"); err != nil {
		t.Fatalf("event stream: err=%v", err)
	}
}
