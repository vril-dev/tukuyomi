package bottelemetry

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type closeTrackingBody struct {
	io.Reader
	closed bool
}

func (b *closeTrackingBody) Close() error {
	b.closed = true
	return nil
}

func TestInjectHTMLInsertsBeforeBodyClose(t *testing.T) {
	body := []byte("<html><body><h1>Hello</h1></body></html>")
	updated, changed := InjectHTML(body, "tky_bot", 60)
	if !changed {
		t.Fatal("expected injection")
	}
	out := string(updated)
	if !strings.Contains(out, ScriptMarker) {
		t.Fatalf("missing marker: %s", out)
	}
	if !strings.Contains(out, "</script></body>") {
		t.Fatalf("script should be inserted before body close: %s", out)
	}
}

func TestInjectHTMLSkipsExistingMarker(t *testing.T) {
	body := []byte(`<html><body><script id="tukuyomi-bot-telemetry"></script></body></html>`)
	updated, changed := InjectHTML(body, "tky_bot", 60)
	if changed {
		t.Fatal("did not expect duplicate injection")
	}
	if string(updated) != string(body) {
		t.Fatal("body changed unexpectedly")
	}
}

func TestBufferResponseBodyWithLimit(t *testing.T) {
	res := &http.Response{
		Header:        http.Header{},
		Body:          io.NopCloser(strings.NewReader("hello")),
		ContentLength: 5,
	}
	if err := BufferResponseBodyWithLimit(res, 10); err != nil {
		t.Fatalf("BufferResponseBodyWithLimit: %v", err)
	}
	if res.ContentLength != 5 || res.Header.Get("Content-Length") != "5" {
		t.Fatalf("unexpected response metadata: length=%d header=%q", res.ContentLength, res.Header.Get("Content-Length"))
	}
	got, _ := io.ReadAll(res.Body)
	if string(got) != "hello" {
		t.Fatalf("body=%q want hello", string(got))
	}

	res = &http.Response{Body: io.NopCloser(strings.NewReader("too long"))}
	if err := BufferResponseBodyWithLimit(res, 3); err != io.ErrShortBuffer {
		t.Fatalf("err=%v want ErrShortBuffer", err)
	}
}

// A body of unknown length that is over the limit is sent unchanged, so what
// the buffering read must be given back, and the body must still close.
func TestBufferResponseBodyWithLimitGivesBackBodyOverLimit(t *testing.T) {
	body := &closeTrackingBody{Reader: strings.NewReader("too long for the limit")}
	res := &http.Response{Header: http.Header{}, Body: body, ContentLength: -1}
	if err := BufferResponseBodyWithLimit(res, 3); err != io.ErrShortBuffer {
		t.Fatalf("err=%v want ErrShortBuffer", err)
	}
	got, err := io.ReadAll(res.Body)
	if err != nil || string(got) != "too long for the limit" {
		t.Fatalf("body=%q err=%v, want all of it", got, err)
	}
	if res.ContentLength != -1 || res.Header.Get("Content-Length") != "" {
		t.Fatalf("length=%d header=%q, want the length left unknown", res.ContentLength, res.Header.Get("Content-Length"))
	}
	_ = res.Body.Close()
	if !body.closed {
		t.Fatal("the original body was not closed")
	}
}

func TestBufferResponseBodyWithLimitKeepsReadError(t *testing.T) {
	broken := errors.New("upstream reset")
	res := &http.Response{Header: http.Header{}, ContentLength: -1, Body: &closeTrackingBody{
		Reader: io.MultiReader(strings.NewReader("ab"), readerFunc(func([]byte) (int, error) { return 0, broken })),
	}}
	if err := BufferResponseBodyWithLimit(res, 10); !errors.Is(err, broken) {
		t.Fatalf("err=%v want %v", err, broken)
	}
	got, err := io.ReadAll(res.Body)
	if string(got) != "ab" || !errors.Is(err, broken) {
		t.Fatalf("body=%q err=%v, want ab and the read error", got, err)
	}
}
