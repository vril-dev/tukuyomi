package handler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"golang.org/x/net/http2/hpack"
	"sync"
)

func TestNativeHTTP2TransportH2CRoundTripBodiesAndTrailers(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 8192)
	upstream := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Proto; !strings.HasPrefix(got, "HTTP/2") {
			t.Fatalf("upstream proto=%q want HTTP/2", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read request body: %v", err)
		}
		if !bytes.Equal(body, payload) {
			t.Fatalf("request body length=%d want=%d", len(body), len(payload))
		}
		if got := r.Trailer.Get("X-Client-Trailer"); got != "done" {
			t.Fatalf("request trailer=%q want done", got)
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Trailer", "X-Upstream-Trailer")
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte("created")); err != nil {
			t.Fatalf("write response: %v", err)
		}
		w.Header().Set("X-Upstream-Trailer", "ok")
	}), &http2.Server{}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodPost, upstream.URL+"/upload?q=1", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.ContentLength = int64(len(payload))
	req.Trailer = http.Header{"X-Client-Trailer": []string{"done"}}

	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.StatusCode; got != http.StatusCreated {
		t.Fatalf("status=%d want=%d", got, http.StatusCreated)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	if got := string(body); got != "created" {
		t.Fatalf("response body=%q want created", got)
	}
	if got := resp.Trailer.Get("X-Upstream-Trailer"); got != "ok" {
		t.Fatalf("response trailer=%q want ok", got)
	}
}

func TestNativeHTTP2TransportTLSALPNAndHTTP1Fallback(t *testing.T) {
	t.Run("negotiates h2", func(t *testing.T) {
		upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Upstream-Proto", r.Proto)
			w.WriteHeader(http.StatusNoContent)
		}))
		upstream.EnableHTTP2 = true
		upstream.StartTLS()
		defer upstream.Close()

		rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
			TLSInsecureSkipVerify: true,
		}), proxyTransportProfile{HTTP2Mode: proxyHTTP2ModeForceAttempt, TLS: proxyTransportTLSConfig{InsecureSkipVerify: true}}, proxyHTTP2ModeForceAttempt)
		if err != nil {
			t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
		}
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/h2", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		defer resp.Body.Close()
		if got := resp.Header.Get("X-Upstream-Proto"); !strings.HasPrefix(got, "HTTP/2") {
			t.Fatalf("upstream proto=%q want HTTP/2", got)
		}
	})

	t.Run("falls back to native h1 when ALPN does not select h2", func(t *testing.T) {
		upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Upstream-Proto", r.Proto)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer upstream.Close()

		rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
			TLSInsecureSkipVerify: true,
		}), proxyTransportProfile{HTTP2Mode: proxyHTTP2ModeForceAttempt, TLS: proxyTransportTLSConfig{InsecureSkipVerify: true}}, proxyHTTP2ModeForceAttempt)
		if err != nil {
			t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
		}
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodGet, upstream.URL+"/h1", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		defer resp.Body.Close()
		if got := resp.Header.Get("X-Upstream-Proto"); got != "HTTP/1.1" {
			t.Fatalf("upstream proto=%q want HTTP/1.1 fallback", got)
		}
	})
}

func TestNativeHTTP2TransportRejectsConnectionSpecificRequestHeaders(t *testing.T) {
	upstream := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("upstream should not receive invalid HTTP/2 request")
	}), &http2.Server{}))
	defer upstream.Close()

	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, upstream.URL+"/bad", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Connection", "close")
	if _, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "forbidden HTTP/2 request header") {
		t.Fatalf("RoundTrip err=%v want forbidden header error", err)
	}
}

func TestNativeHTTP2TransportRejectsInvalidResponseFraming(t *testing.T) {
	t.Run("content-length mismatch", func(t *testing.T) {
		rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
			nativeHTTP2RawWriteHeaders(t, fr, streamID, false,
				hpack.HeaderField{Name: ":status", Value: "200"},
				hpack.HeaderField{Name: "content-length", Value: "5"},
			)
			if err := fr.WriteData(streamID, true, []byte("abc")); err != nil {
				t.Errorf("WriteData: %v", err)
			}
		})
		rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
		if err != nil {
			t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
		}
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err == nil || !strings.Contains(err.Error(), "Content-Length mismatch") {
			t.Fatalf("ReadAll body=%q err=%v want Content-Length mismatch", string(body), err)
		}
	})

	t.Run("switching protocols", func(t *testing.T) {
		rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
			nativeHTTP2RawWriteHeaders(t, fr, streamID, true,
				hpack.HeaderField{Name: ":status", Value: "101"},
			)
		})
		rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
		if err != nil {
			t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
		}
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if _, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "101 Switching Protocols") {
			t.Fatalf("RoundTrip err=%v want 101 rejection", err)
		}
	})
}

// An upstream that retires a connection can answer, or refuse, a request and
// close the connection before the request's goroutine runs again.
func TestNativeHTTP2ConnectionEndsRightAfterTheAnswer(t *testing.T) {
	for range 100 {
		for _, answered := range []bool{true, false} {
			conn, peer := net.Pipe()
			defer peer.Close()
			s := newNativeHTTP2Session(nil, nativeHTTP2ConnKey{}, conn)
			req := httptest.NewRequest(http.MethodPost, "http://upstream.test/", strings.NewReader("body"))
			st, ok, err := s.tryOpenStream(req)
			if err != nil || !ok {
				t.Fatalf("open stream: ok=%v err=%v", ok, err)
			}
			headersWritten := make(chan error, 1)
			headersWritten <- nil
			st.headersWritten = headersWritten
			if answered {
				st.queueResponse(&http.Response{StatusCode: http.StatusOK})
				st.markRemoteClosed()
			} else { // as after a GOAWAY with a lower last stream ID
				s.releaseStream(st, nativeHTTP2StreamError{StreamID: st.id, Unprocessed: true})
			}
			s.closeWithError(io.EOF)
			close(s.done)

			resp, err := s.roundTrip(req, st)
			if answered && (err != nil || resp.StatusCode != http.StatusOK) {
				t.Fatalf("a complete response was lost: %v", err)
			}
			if !answered && !nativeHTTP2RequestUnprocessed(err) {
				t.Fatalf("err=%v, want one that allows the request to be sent again", err)
			}
		}
	}
}

// An upstream may send its SETTINGS before it reads anything. The connection
// must still begin with the client preface, not with the acknowledgement.
func TestNativeHTTP2PrefaceComesBeforeSettingsAck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for i := range 3000 {
		client, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		server, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		fr := http2.NewFramer(server, nil)
		if err := errors.Join(fr.WriteSettings(), fr.WriteSettingsAck()); err != nil {
			t.Fatal(err)
		}
		s := newNativeHTTP2Session(&nativeHTTP2Transport{}, nativeHTTP2ConnKey{}, client)
		if err := s.start(t.Context()); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		begin := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(server, begin); err != nil || string(begin) != http2.ClientPreface {
			t.Fatalf("connection %d begins with %q: %v", i, begin, err)
		}
		s.closeWithError(errNativeHTTP2StreamClosed)
		_ = server.Close()
	}
}

func TestNativeHTTP2SessionCapacityZeroDrainsPool(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fr := nativeHTTP2RawHandshake(t, conn)
		streamID := nativeHTTP2RawReadRequestStream(t, fr)
		nativeHTTP2RawWriteHeaders(t, fr, streamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
		if err := fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 0}); err != nil {
			t.Errorf("write max concurrent zero settings: %v", err)
			return
		}
		if err := fr.WriteData(streamID, true, nil); err != nil {
			t.Errorf("write first response data: %v", err)
			return
		}

		conn, err = ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fr = nativeHTTP2RawHandshake(t, conn)
		streamID = nativeHTTP2RawReadRequestStream(t, fr)
		nativeHTTP2RawWriteHeaders(t, fr, streamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
		nativeHTTP2RawHoldUntilClientSettles(conn, fr)
	}()

	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		MaxConnsPerHost:       1,
		ResponseHeaderTimeout: 1,
	}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	body := nativeHTTP2RoundTripBody(t, rt, "http://"+ln.Addr().String()+"/one")
	if len(body) != 0 {
		t.Fatalf("first body length=%d want 0", len(body))
	}
	if !waitNativeHTTP2TransportDrained(rt, time.Second) {
		t.Fatal("first session was not drained after upstream disabled concurrent streams")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ln.Addr().String()+"/two", nil)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("second RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.StatusCode; got != http.StatusNoContent {
		t.Fatalf("second status=%d want 204", got)
	}
}

// The Gateway calls CloseIdleConnections on a transport that it stops using,
// as when the configuration is applied. A connection that has requests then
// serves them and closes when the last one has ended.
func TestNativeHTTP2CloseIdleConnectionsClosesBusyConnectionLater(t *testing.T) {
	arrived := make(chan struct{}, 2)
	release := make(chan struct{})
	rt, rawURL, _ := nativeHTTP2SharedSessionForTest(t, ProxyRulesConfig{}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/held" {
			arrived <- struct{}{}
			<-release
		}
		_, _ = io.WriteString(w, "done")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	get := func(path string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL+path, nil)
		if err != nil {
			return err
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err == nil && string(body) != "done" {
			err = fmt.Errorf("body = %q", body)
		}
		return err
	}
	// Open the one connection that the two held requests then share.
	if err := get("/first"); err != nil {
		t.Fatalf("first request: %v", err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- get("/held") }()
	}
	for range 2 {
		select {
		case <-arrived:
		case <-ctx.Done():
			t.Fatal("the upstream did not get the requests")
		}
	}

	rt.CloseIdleConnections()
	for range 2 {
		select {
		case release <- struct{}{}:
		case <-ctx.Done():
			t.Fatal("no request is waiting for its answer")
		}
		if err := <-results; err != nil {
			t.Fatalf("request in progress: %v", err)
		}
	}
	if !waitNativeHTTP2TransportDrained(rt, time.Second) {
		t.Fatal("the connection stayed open after its last request")
	}

	// A request that took the transport before it was replaced may still
	// open a connection.
	if err := get("/late"); err != nil {
		t.Fatalf("late request: %v", err)
	}
	if !waitNativeHTTP2TransportDrained(rt, time.Second) {
		t.Fatal("the connection of the late request stayed open")
	}
}

func TestNativeHTTP2TrailerStateRejectsTrailingHeadersWithoutEndStream(t *testing.T) {
	rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
		nativeHTTP2RawWriteHeaders(t, fr, streamID, false,
			hpack.HeaderField{Name: ":status", Value: "200"},
		)
		nativeHTTP2RawWriteHeaders(t, fr, streamID, false,
			hpack.HeaderField{Name: "x-upstream-trailer", Value: "late"},
		)
	})
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		if !strings.Contains(err.Error(), "trailing HEADERS without END_STREAM") {
			t.Fatalf("RoundTrip err=%v want trailing HEADERS rejection", err)
		}
		return
	}
	defer resp.Body.Close()
	_, err = io.ReadAll(resp.Body)
	if err == nil || !strings.Contains(err.Error(), "trailing HEADERS without END_STREAM") {
		t.Fatalf("ReadAll err=%v want trailing HEADERS rejection", err)
	}
}

func TestNativeHTTP2RapidResetBurstClosesSession(t *testing.T) {
	rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
		if err := fr.WriteRSTStream(streamID, http2.ErrCodeCancel); err != nil {
			t.Errorf("WriteRSTStream: %v", err)
			return
		}
		for i := 1; i < nativeHTTP2RapidResetLimit+1; i++ {
			nextID := nativeHTTP2RawReadRequestStream(t, fr)
			if err := fr.WriteRSTStream(nextID, http2.ErrCodeCancel); err != nil {
				t.Errorf("WriteRSTStream %d: %v", i, err)
				return
			}
		}
	})
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	var lastErr error
	for i := 0; i < nativeHTTP2RapidResetLimit+1; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL+"?n="+strconv.Itoa(i), nil)
		if err != nil {
			cancel()
			t.Fatalf("NewRequestWithContext: %v", err)
		}
		resp, err := rt.RoundTrip(req)
		cancel()
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("RoundTrip %d succeeded; want reset error", i)
		}
		lastErr = err
	}
	var rapid nativeHTTP2RapidResetError
	if !errors.As(lastErr, &rapid) {
		t.Fatalf("last err=%v want nativeHTTP2RapidResetError", lastErr)
	}
}

// REFUSED_STREAM says that the upstream did not process a request, which is
// why it does not count toward the rapid-reset limit. After the response has
// begun it is a plain reset and counts like any other.
func TestNativeHTTP2RefusedStreamAfterResponseCountsAsReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conn.Close()
				fr := nativeHTTP2RawHandshake(t, conn)
				for {
					frame, err := fr.ReadFrame()
					if err != nil {
						return
					}
					headers, ok := frame.(*http2.HeadersFrame)
					if !ok {
						continue
					}
					nativeHTTP2RawWriteHeaders(t, fr, headers.StreamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
					if err := fr.WriteRSTStream(headers.StreamID, http2.ErrCodeRefusedStream); err != nil {
						return
					}
				}
			}()
		}
	}()
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	rawURL := "http://" + ln.Addr().String() + "/"
	for i := 0; i < 2*nativeHTTP2RapidResetLimit; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL+"?n="+strconv.Itoa(i), nil)
		resp, err := rt.RoundTrip(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		cancel()
	}
	if got := conns.Load(); got < 2 {
		t.Fatalf("upstream connections=%d: resets after the response did not close the connection", got)
	}
}

// Refusals of more requests than the rapid-reset limit allows resets do not
// close the connection, on which the upstream still works on another request.
func TestNativeHTTP2RefusedStreamsKeepSession(t *testing.T) {
	const refused = nativeHTTP2RapidResetLimit/(nativeHTTP2MaxRetries+1) + 1
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	arrived := make(chan struct{})
	// The first connection holds its first request until it has refused all
	// attempts of the others. Every other request is refused.
	serve := func(conn net.Conn, holds bool) {
		defer conn.Close()
		fr := nativeHTTP2RawHandshake(t, conn)
		var held uint32
		refusals := 0
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				return
			}
			headers, ok := frame.(*http2.HeadersFrame)
			if !ok {
				continue
			}
			if holds && held == 0 {
				held = headers.StreamID
				close(arrived)
				continue
			}
			if err := fr.WriteRSTStream(headers.StreamID, http2.ErrCodeRefusedStream); err != nil {
				return
			}
			if refusals++; holds && refusals == refused*(nativeHTTP2MaxRetries+1) {
				nativeHTTP2RawWriteHeaders(t, fr, held, true, hpack.HeaderField{Name: ":status", Value: "204"})
			}
		}
	}
	go func() {
		for holds := true; ; holds = false {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(conn, holds)
		}
	}()
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	rt.retryWait = time.Millisecond
	rawURL := "http://" + ln.Addr().String() + "/"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	posted := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, strings.NewReader("order"))
		resp, err := rt.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		posted <- err
	}()
	select {
	case <-arrived:
	case <-ctx.Done():
		t.Fatal("the upstream did not get the POST")
	}
	var wg sync.WaitGroup
	for range refused {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
			if _, err := rt.RoundTrip(req); !nativeHTTP2RequestUnprocessed(err) {
				t.Errorf("err = %v, want the refusal of the last attempt", err)
			}
		}()
	}
	wg.Wait()
	if err := <-posted; err != nil {
		t.Fatalf("POST on the same connection: %v", err)
	}
}

func TestNativeHTTP2StreamCloseKeepsTerminalState(t *testing.T) {
	for _, closeSession := range []bool{false, true} {
		for _, closeRemote := range []bool{false, true} {
			name := "session=" + strconv.FormatBool(closeSession) + "/remote=" + strconv.FormatBool(closeRemote)
			t.Run(name, func(t *testing.T) {
				conn, peer := net.Pipe()
				defer conn.Close()
				defer peer.Close()
				s := newNativeHTTP2Session(nil, nativeHTTP2ConnKey{}, conn)
				req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
				st, ok, err := s.tryOpenStream(req)
				if err != nil || !ok {
					t.Fatalf("tryOpenStream: ok=%v err=%v", ok, err)
				}
				closeErr := errors.New("upstream reset")
				if closeSession {
					s.closeWithError(closeErr)
				} else {
					s.releaseStream(st, closeErr)
				}
				// END_STREAM completion can arrive after a reset or connection failure.
				if closeRemote {
					st.markRemoteClosed()
				} else {
					st.markLocalClosed()
				}
				st.mu.Lock()
				state := st.state
				st.mu.Unlock()
				if state != nativeHTTP2StreamClosed {
					t.Fatalf("late END_STREAM reopened stream state: %d", state)
				}
				if !errors.Is(st.terminalError(), closeErr) {
					t.Fatalf("terminal error=%v want %v", st.terminalError(), closeErr)
				}
				select {
				case <-st.done:
				default:
					t.Fatal("closed stream did not notify waiters")
				}
			})
		}
	}
}

func TestNativeHTTP2ConcurrentStreamReleaseAndLocalClose(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	s := newNativeHTTP2Session(nil, nativeHTTP2ConnKey{}, conn)
	for range 64 {
		openStream := func() *nativeHTTP2Stream {
			req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
			st, ok, err := s.tryOpenStream(req)
			if err != nil || !ok {
				t.Fatalf("tryOpenStream: ok=%v err=%v", ok, err)
			}
			return st
		}
		st, other := openStream(), openStream()
		if n, err := s.reserveSendWindow(context.Background(), st, 17); n != 17 || err != nil {
			t.Fatalf("reserveSendWindow: n=%d err=%v", n, err)
		}
		connWindow, streamWindow := s.connSendWindow, st.sendWindow
		start, finished := make(chan struct{}), make(chan struct{}, 3)
		closeErr := errors.New("upstream reset")
		for _, fn := range []func(){
			st.markLocalClosed,
			func() { s.releaseStream(st, closeErr) },
			func() { s.releaseStream(st, closeErr) },
		} {
			go func() {
				<-start
				fn()
				finished <- struct{}{}
			}()
		}
		close(start)
		for range 3 {
			select {
			case <-finished:
			case <-time.After(2 * time.Second):
				t.Fatal("stream release deadlocked")
			}
		}
		if s.activeStreams != 1 || len(s.streams) != 1 || s.streams[other.id] != other {
			t.Fatalf("release affected another stream: active=%d streams=%d", s.activeStreams, len(s.streams))
		}
		if _, err := s.reserveSendWindow(context.Background(), st, 1); !errors.Is(err, errNativeHTTP2StreamClosed) {
			t.Fatalf("released stream reserved send window: %v", err)
		}
		if s.connSendWindow != connWindow || st.sendWindow != streamWindow {
			t.Fatal("stream release changed flow-control accounting")
		}
		if st.state != nativeHTTP2StreamClosed || !errors.Is(st.terminalError(), closeErr) {
			t.Fatalf("release state=%d error=%v", st.state, st.terminalError())
		}
		s.releaseStream(other, nil)
	}
}

func TestNativeHTTP2ConcurrentDrainAndSessionClose(t *testing.T) {
	for range 64 {
		conn, peer := net.Pipe()
		s := newNativeHTTP2Session(nil, nativeHTTP2ConnKey{}, conn)
		req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
		st, ok, err := s.tryOpenStream(req)
		if err != nil || !ok {
			_ = conn.Close()
			_ = peer.Close()
			t.Fatalf("tryOpenStream: ok=%v err=%v", ok, err)
		}
		s.registered = true
		s.remoteMaxStreams = 0
		start, finished := make(chan struct{}), make(chan struct{}, 2)
		for _, fn := range []func(){
			func() { s.releaseStream(st, nil) },
			func() { s.closeWithError(io.ErrUnexpectedEOF) },
		} {
			go func() {
				<-start
				fn()
				finished <- struct{}{}
			}()
		}
		close(start)
		for range 2 {
			select {
			case <-finished:
			case <-time.After(2 * time.Second):
				_ = conn.Close()
				_ = peer.Close()
				t.Fatal("draining stream and session close deadlocked")
			}
		}
		_ = conn.Close()
		_ = peer.Close()
		if !s.closed || s.activeStreams != 0 || len(s.streams) != 0 {
			t.Fatalf("session close left streams: closed=%v active=%d streams=%d", s.closed, s.activeStreams, len(s.streams))
		}
		select {
		case <-st.done:
		default:
			t.Fatal("draining stream did not close")
		}
	}
}

func TestNativeHTTP2RequestHeaderListSizeRejectsBeforeStreamID(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	streamIDCh := make(chan uint32, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		fr := nativeHTTP2RawHandshakeWithSettings(t, conn, http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 512})
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				_ = conn.Close()
				break
			}
			if _, ok := frame.(*http2.HeadersFrame); ok {
				t.Errorf("oversized request reached upstream as HEADERS on stream %d", frame.Header().StreamID)
				_ = conn.Close()
				return
			}
		}

		conn, err = ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fr = nativeHTTP2RawHandshakeWithSettings(t, conn, http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 512})
		streamID := nativeHTTP2RawReadRequestStream(t, fr)
		streamIDCh <- streamID
		nativeHTTP2RawWriteHeaders(t, fr, streamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
	}()

	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		ResponseHeaderTimeout: 1,
	}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/oversized", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Large", strings.Repeat("a", 1024))
	if resp, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "header list size") {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("oversized RoundTrip err=%v want header list size rejection", err)
	}
	// The session stays usable after a request that was not sent.
	rt.CloseIdleConnections()

	req, err = http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/small", nil)
	if err != nil {
		t.Fatalf("NewRequest small: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("small RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if got := resp.StatusCode; got != http.StatusNoContent {
		t.Fatalf("small status=%d want 204", got)
	}
	select {
	case streamID := <-streamIDCh:
		if streamID != 1 {
			t.Fatalf("small request streamID=%d want 1; rejected request consumed a stream ID", streamID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive small request")
	}
}

// A request that cannot be sent must not close the session: other requests
// may already be using it, and would fail with this request's error.
func TestNativeHTTP2UnsendableRequestKeepsSession(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var conns atomic.Int32
	srv := &http.Server{
		Handler: h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}), &http2.Server{}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				conns.Add(1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	for _, host := range []string{"a b", "example.com"} {
		req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Host = host
		resp, err := rt.RoundTrip(req)
		if host == "a b" {
			if !isNativeRequestBuildError(err) {
				t.Fatalf("unsendable RoundTrip err=%v want a request build error", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_ = resp.Body.Close()
	}
	if got := conns.Load(); got != 1 {
		t.Fatalf("upstream connections=%d want 1", got)
	}
}

func TestNativeHTTP2ReadDeadlineClosesSilentUpstream(t *testing.T) {
	rawURL := nativeHTTP2RawServerURL(t, func(_ *http2.Framer, _ uint32) {
		time.Sleep(500 * time.Millisecond)
	})
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	rt.headerWait = 50 * time.Millisecond
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	_, err = rt.RoundTrip(req)
	if err == nil || !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("RoundTrip err=%v want read timeout", err)
	}
}

func TestNativeHTTP2GoAwayBoundary(t *testing.T) {
	t.Run("oversized debug data", func(t *testing.T) {
		rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, _ uint32) {
			if err := fr.WriteGoAway(0, http2.ErrCodeEnhanceYourCalm, bytes.Repeat([]byte("x"), nativeHTTP2MaxGoAwayDebugBytes+1)); err != nil {
				t.Errorf("WriteGoAway: %v", err)
			}
		})
		rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
		if err != nil {
			t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
		}
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		_, err = rt.RoundTrip(req)
		if err == nil || !strings.Contains(err.Error(), "GOAWAY debug data") {
			t.Fatalf("RoundTrip err=%v want oversized GOAWAY debug rejection", err)
		}
	})

	t.Run("increasing last stream id", func(t *testing.T) {
		rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
			if err := fr.WriteGoAway(streamID, http2.ErrCodeNo, nil); err != nil {
				t.Errorf("WriteGoAway first: %v", err)
				return
			}
			if err := fr.WriteGoAway(streamID+2, http2.ErrCodeNo, nil); err != nil {
				t.Errorf("WriteGoAway second: %v", err)
			}
		})
		rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
		if err != nil {
			t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
		}
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		_, err = rt.RoundTrip(req)
		if err == nil || !strings.Contains(err.Error(), "increased last_stream_id") {
			t.Fatalf("RoundTrip err=%v want increasing GOAWAY rejection", err)
		}
	})
}

func TestNativeHTTP2IdleStreamAndFrameSizeViolations(t *testing.T) {
	cases := []struct {
		name    string
		write   func(*testing.T, *http2.Framer, uint32)
		wantErr string
	}{
		{
			name: "even response headers",
			write: func(t *testing.T, fr *http2.Framer, _ uint32) {
				nativeHTTP2RawWriteHeaders(t, fr, 2, true, hpack.HeaderField{Name: ":status", Value: "200"})
			},
			wantErr: "HEADERS on even stream",
		},
		{
			name: "data on idle stream",
			write: func(t *testing.T, fr *http2.Framer, streamID uint32) {
				if err := fr.WriteData(streamID+2, true, []byte("idle")); err != nil {
					t.Errorf("WriteData: %v", err)
				}
			},
			wantErr: "DATA on idle stream",
		},
		{
			name: "oversized unknown frame",
			write: func(t *testing.T, fr *http2.Framer, _ uint32) {
				if err := fr.WriteRawFrame(0xff, 0, 0, bytes.Repeat([]byte("x"), int(nativeHTTP2DefaultMaxFrameSize)+1)); err != nil {
					t.Errorf("WriteRawFrame: %v", err)
				}
			},
			wantErr: "frame length",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
				tc.write(t, fr, streamID)
			})
			rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
			if err != nil {
				t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
			}
			defer rt.CloseIdleConnections()

			req, err := http.NewRequest(http.MethodGet, rawURL, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			_, err = rt.RoundTrip(req)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("RoundTrip err=%v want %q", err, tc.wantErr)
			}
		})
	}
}

func TestNativeHTTP2RequestBoundaryRejection(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*http.Request)
		wantErr string
	}{
		{
			name: "empty method",
			mutate: func(req *http.Request) {
				req.Method = ""
			},
			wantErr: "invalid request method",
		},
		{
			name: "host header duplicate",
			mutate: func(req *http.Request) {
				req.Header.Set("Host", "evil.example")
			},
			wantErr: "duplicate HTTP/2 authority",
		},
		{
			name: "non ascii opaque path",
			mutate: func(req *http.Request) {
				req.URL = &url.URL{Scheme: "http", Host: req.URL.Host, Opaque: "//" + req.URL.Host + "/é"}
			},
			wantErr: "invalid upstream :path",
		},
		{
			name: "raw query newline",
			mutate: func(req *http.Request) {
				req.URL.RawQuery = "x=\n"
			},
			wantErr: "invalid upstream :path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nativeHTTP2AssertInvalidRequestDoesNotWriteHeaders(t, tc.mutate, tc.wantErr)
		})
	}
}

func nativeHTTP2RawServerURL(t *testing.T, writeResponse func(*http2.Framer, uint32)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fr := nativeHTTP2RawHandshake(t, conn)
		streamID := nativeHTTP2RawReadRequestStream(t, fr)
		writeResponse(fr, streamID)
	}()
	return "http://" + ln.Addr().String() + "/"
}

func nativeHTTP2RawHandshake(t *testing.T, conn net.Conn) *http2.Framer {
	return nativeHTTP2RawHandshakeWithSettings(t, conn)
}

func nativeHTTP2RawHandshakeWithSettings(t *testing.T, conn net.Conn, settings ...http2.Setting) *http2.Framer {
	t.Helper()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		t.Errorf("read preface: %v", err)
		return http2.NewFramer(conn, conn)
	}
	if string(preface) != http2.ClientPreface {
		t.Errorf("preface=%q", string(preface))
		return http2.NewFramer(conn, conn)
	}
	fr := http2.NewFramer(conn, conn)
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Errorf("read client settings: %v", err)
		return fr
	}
	if _, ok := frame.(*http2.SettingsFrame); !ok {
		t.Errorf("first frame=%T want SETTINGS", frame)
		return fr
	}
	if err := fr.WriteSettings(settings...); err != nil {
		t.Errorf("write settings: %v", err)
		return fr
	}
	if err := fr.WriteSettingsAck(); err != nil {
		t.Errorf("write settings ack: %v", err)
	}
	return fr
}

func nativeHTTP2RawReadRequestStream(t *testing.T, fr *http2.Framer) uint32 {
	t.Helper()
	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Errorf("read request frame: %v", err)
			return 0
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			continue
		case *http2.WindowUpdateFrame:
			continue
		case *http2.HeadersFrame:
			return f.StreamID
		}
	}
}

func waitNativeHTTP2TransportDrained(rt *nativeHTTP2Transport, wait time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		rt.mu.Lock()
		sessionCount := 0
		for _, list := range rt.sessions {
			sessionCount += len(list)
		}
		activeCount := 0
		for _, count := range rt.active {
			activeCount += count
		}
		rt.mu.Unlock()
		if sessionCount == 0 && activeCount == 0 {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

func nativeHTTP2RawHoldUntilClientSettles(conn net.Conn, fr *http2.Framer) {
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = fr.ReadFrame()
	_ = conn.SetReadDeadline(time.Time{})
}

func nativeHTTP2RoundTripBody(t *testing.T, rt http.RoundTripper, rawURL string) []byte {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	return body
}

func nativeHTTP2AssertInvalidRequestDoesNotWriteHeaders(t *testing.T, mutate func(*http.Request), wantErr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	streamIDCh := make(chan uint32, 1)
	invalidConnDone := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(invalidConnDone)
			return
		}
		fr := nativeHTTP2RawHandshake(t, conn)
		_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				_ = conn.Close()
				break
			}
			if _, ok := frame.(*http2.HeadersFrame); ok {
				t.Errorf("invalid request reached upstream as HEADERS on stream %d", frame.Header().StreamID)
				_ = conn.Close()
				close(invalidConnDone)
				return
			}
		}
		close(invalidConnDone)

		conn, err = ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fr = nativeHTTP2RawHandshake(t, conn)
		streamID := nativeHTTP2RawReadRequestStream(t, fr)
		streamIDCh <- streamID
		nativeHTTP2RawWriteHeaders(t, fr, streamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
		nativeHTTP2RawHoldUntilClientSettles(conn, fr)
	}()

	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{
		ResponseHeaderTimeout: 1,
	}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()

	req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/invalid", nil)
	if err != nil {
		t.Fatalf("NewRequest invalid: %v", err)
	}
	mutate(req)
	if resp, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), wantErr) {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("invalid RoundTrip err=%v want %q", err, wantErr)
	}
	// The session stays usable after a request that was not sent.
	rt.CloseIdleConnections()
	select {
	case <-invalidConnDone:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not finish invalid request connection")
	}

	req, err = http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/small", nil)
	if err != nil {
		t.Fatalf("NewRequest small: %v", err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("small RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if got := resp.StatusCode; got != http.StatusNoContent {
		t.Fatalf("small status=%d want 204", got)
	}
	select {
	case streamID := <-streamIDCh:
		if streamID != 1 {
			t.Fatalf("small request streamID=%d want 1; invalid request consumed a stream ID", streamID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream did not receive small request")
	}
}

func nativeHTTP2RawWriteHeaders(t *testing.T, fr *http2.Framer, streamID uint32, endStream bool, fields ...hpack.HeaderField) {
	t.Helper()
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, field := range fields {
		if err := enc.WriteField(field); err != nil {
			t.Fatalf("encode header: %v", err)
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      streamID,
		BlockFragment: block.Bytes(),
		EndStream:     endStream,
		EndHeaders:    true,
	}); err != nil {
		t.Fatalf("WriteHeaders: %v", err)
	}
}

func nativeHTTP2SharedSessionForTest(t *testing.T, cfg ProxyRulesConfig, h http.HandlerFunc) (rt *nativeHTTP2Transport, rawURL string, conns *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	conns = new(atomic.Int32)
	srv := &http.Server{
		Handler: h2c.NewHandler(h, &http2.Server{}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				conns.Add(1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	cfg.MaxConnsPerHost = 1
	rt, err = buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(cfg), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	t.Cleanup(rt.CloseIdleConnections)
	return rt, "http://" + ln.Addr().String(), conns
}

// Many requests share one session. The upstream answers before it has read the
// request body, and then resets the stream with NO_ERROR.
func TestNativeHTTP2ConcurrentRequestsWithEarlyAnswers(t *testing.T) {
	want := strings.Repeat("x", 3000)
	rt, rawURL, conns := nativeHTTP2SharedSessionForTest(t, ProxyRulesConfig{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Id", r.Header.Get("X-Id"))
		_, _ = io.WriteString(w, want)
	})
	var wg sync.WaitGroup
	for worker := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 20 {
				id := strconv.Itoa(worker) + "-" + strconv.Itoa(i)
				req, _ := http.NewRequest(http.MethodPost, rawURL, io.NopCloser(strings.NewReader("hello")))
				req.ContentLength = 5
				req.Header.Set("X-Id", id)
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Errorf("RoundTrip %s: %v", id, err)
					return
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || string(body) != want || resp.Header.Get("X-Id") != id {
					t.Errorf("response %s: id=%q bytes=%d err=%v", id, resp.Header.Get("X-Id"), len(body), err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := conns.Load(); got != 1 {
		t.Fatalf("upstream connections=%d want 1", got)
	}
}

// What one request does must not end or hold up the others on its session.
func TestNativeHTTP2RequestDoesNotDisturbOthersOnSession(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		flush := w.(http.Flusher).Flush
		switch r.URL.Path {
		case "/endless":
			for chunk := make([]byte, 16<<10); ; flush() {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		case "/events":
			for range 300 {
				_, _ = io.WriteString(w, "data: x\n\n")
				flush()
			}
			<-r.Context().Done()
		case "/silent", "/unread-upload":
			<-r.Context().Done()
		case "/long":
			flush()
			time.Sleep(600 * time.Millisecond)
			_, _ = io.WriteString(w, "done")
		}
	}
	for _, tc := range []struct {
		name string
		run  func(t *testing.T, rt *nativeHTTP2Transport, rawURL string)
	}{
		{"cancelled downloads", func(t *testing.T, rt *nativeHTTP2Transport, rawURL string) {
			for range 5 {
				req, _ := http.NewRequest(http.MethodGet, rawURL+"/endless", nil)
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Errorf("RoundTrip: %v", err)
					return
				}
				_, _ = io.CopyN(io.Discard, resp.Body, 100<<10)
				_ = resp.Body.Close()
			}
		}},
		{"response that is not read", func(t *testing.T, rt *nativeHTTP2Transport, rawURL string) {
			req, _ := http.NewRequest(http.MethodGet, rawURL+"/events", nil)
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Errorf("RoundTrip: %v", err)
				return
			}
			t.Cleanup(func() { _ = resp.Body.Close() })
		}},
		{"response headers time out", func(t *testing.T, rt *nativeHTTP2Transport, rawURL string) {
			req, _ := http.NewRequest(http.MethodGet, rawURL+"/silent", nil)
			if _, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "timeout") {
				t.Errorf("RoundTrip err=%v want a timeout", err)
			}
		}},
		{"upload that is not read", func(t *testing.T, rt *nativeHTTP2Transport, rawURL string) {
			// It uses up the window of the stream and of the connection.
			req, _ := http.NewRequest(http.MethodPost, rawURL+"/unread-upload", io.NopCloser(bytes.NewReader(make([]byte, 4<<20))))
			req.ContentLength = 4 << 20
			if _, err := rt.RoundTrip(req); err == nil || !strings.Contains(err.Error(), "flow-control window timeout") {
				t.Errorf("RoundTrip err=%v want a flow-control timeout", err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, rawURL, conns := nativeHTTP2SharedSessionForTest(t, ProxyRulesConfig{}, handler)
			rt.headerWait = 200 * time.Millisecond
			longCtx, cancelLong := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelLong()
			req, _ := http.NewRequestWithContext(longCtx, http.MethodGet, rawURL+"/long", nil)
			long, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			defer long.Body.Close()
			tc.run(t, rt, rawURL)
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			req, _ = http.NewRequestWithContext(ctx, http.MethodPost, rawURL+"/", strings.NewReader("hello"))
			next, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("next request: %v", err)
			}
			_ = next.Body.Close()
			if body, err := io.ReadAll(long.Body); err != nil || string(body) != "done" {
				t.Fatalf("request in progress: body=%q err=%v", body, err)
			}
			if got := conns.Load(); got != 1 {
				t.Fatalf("upstream connections=%d want 1", got)
			}
		})
	}
}

// A complete response stays complete, whatever happens to the stream or the
// connection before the caller reads it.
func TestNativeHTTP2CompleteResponseSurvivesReset(t *testing.T) {
	for _, code := range []http2.ErrCode{http2.ErrCodeNo, http2.ErrCodeCancel} {
		t.Run(code.String(), func(t *testing.T) {
			rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
				nativeHTTP2RawWriteHeaders(t, fr, streamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
				_ = fr.WriteData(streamID, false, []byte("hello "))
				_ = fr.WriteData(streamID, true, []byte("world"))
				_ = fr.WriteRSTStream(streamID, code)
			})
			rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
			if err != nil {
				t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
			}
			defer rt.CloseIdleConnections()
			req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			defer resp.Body.Close()
			time.Sleep(50 * time.Millisecond) // the reset and the close arrive
			if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "hello world" {
				t.Fatalf("body=%q err=%v", body, err)
			}
		})
	}
}

// An incomplete response ends with an error after the data that arrived.
func TestNativeHTTP2IncompleteResponseFailsAfterItsData(t *testing.T) {
	rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
		nativeHTTP2RawWriteHeaders(t, fr, streamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
		_ = fr.WriteData(streamID, false, []byte("part"))
		_ = fr.WriteRSTStream(streamID, http2.ErrCodeNo)
	})
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err == nil || string(body) != "part" {
		t.Fatalf("body=%q err=%v want the data and an error", body, err)
	}
}

// A cancelled request must not leave its caller waiting for data.
func TestNativeHTTP2CancelEndsBodyRead(t *testing.T) {
	rt, rawURL, _ := nativeHTTP2SharedSessionForTest(t, ProxyRulesConfig{}, func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()
	time.AfterFunc(50*time.Millisecond, cancel)
	read := make(chan error, 1)
	go func() {
		_, err := resp.Body.Read(make([]byte, 1))
		read <- err
	}()
	select {
	case err := <-read:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Read err=%v want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Read did not return after the cancel")
	}
}

// An upstream may not send more than the window it was given.
func TestNativeHTTP2BodyBufferHoldsOneWindow(t *testing.T) {
	var b nativeHTTP2BodyBuffer
	for sent := int64(0); sent < nativeHTTP2InitialWindowSize; sent++ {
		if !b.write([]byte("x")) {
			t.Fatalf("write %d was refused", sent)
		}
	}
	if b.write([]byte("x")) {
		t.Fatal("more than the window was accepted")
	}
	chunk, err := b.next()
	if err != nil {
		t.Fatalf("next: %v", err)
	}
	b.consumed(len(chunk))
	if !b.write(chunk) || b.write([]byte("x")) {
		t.Fatal("reading did not make exactly that much room")
	}
	b.end(nil)
	b.end(errors.New("late"))
	total := 0
	for {
		chunk, err := b.next()
		total += len(chunk)
		if err != nil {
			if err != io.EOF || int64(total) != nativeHTTP2InitialWindowSize {
				t.Fatalf("read %d bytes, err=%v", total, err)
			}
			return
		}
	}
}

// Window that was reserved for a frame that could not be queued goes back to
// the connection.
func TestNativeHTTP2UnsentDataReturnsConnectionWindow(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	s := newNativeHTTP2Session(nil, nativeHTTP2ConnKey{}, conn) // no writer runs
	st, ok, err := s.tryOpenStream(httptest.NewRequest(http.MethodPost, "http://backend.example/", nil))
	if err != nil || !ok {
		t.Fatalf("tryOpenStream: ok=%v err=%v", ok, err)
	}
	for range cap(s.writeCh) {
		s.writeCh <- nativeHTTP2Write{}
	}
	before := s.connSendWindow
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.sendData(ctx, st, []byte("hello"), false); !errors.Is(err, context.Canceled) {
		t.Fatalf("sendData err=%v want context.Canceled", err)
	}
	if s.connSendWindow != before {
		t.Fatalf("connection window=%d want %d", s.connSendWindow, before)
	}
}

// Header blocks depend on the blocks before them. Trailers are sent while
// other requests start.
func TestNativeHTTP2ConcurrentRequestTrailers(t *testing.T) {
	rt, rawURL, conns := nativeHTTP2SharedSessionForTest(t, ProxyRulesConfig{}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, r.Header.Get("X-Id")+" "+r.Trailer.Get("X-Sum"))
	})
	var wg sync.WaitGroup
	for worker := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 30 {
				id := strconv.Itoa(worker) + "-" + strconv.Itoa(i)
				req, _ := http.NewRequest(http.MethodPost, rawURL, io.NopCloser(strings.NewReader("hello")))
				req.Header.Set("X-Id", id)
				req.Trailer = http.Header{"X-Sum": {"sum-" + id}}
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Errorf("RoundTrip %s: %v", id, err)
					return
				}
				body, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if want := id + " sum-" + id; err != nil || string(body) != want {
					t.Errorf("body=%q err=%v want %q", body, err, want)
					return
				}
			}
		}()
	}
	wg.Wait()
	if got := conns.Load(); got != 1 {
		t.Fatalf("upstream connections=%d want 1", got)
	}
}

// An upstream that answers without reading the request body resets the stream
// with NO_ERROR. Trailers that the client sends later must not go to the closed
// stream: the upstream would close the connection with the other requests on it.
func TestNativeHTTP2DoesNotSendTrailersOnClosedStream(t *testing.T) {
	holdArrived := make(chan struct{})
	holdRelease := make(chan struct{})
	rt, rawURL, conns := nativeHTTP2SharedSessionForTest(t, ProxyRulesConfig{}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			close(holdArrived)
			<-holdRelease
			_, _ = io.WriteString(w, "held")
			return
		}
		_, _ = io.WriteString(w, "early")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	held := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL+"/hold", nil)
		resp, err := rt.RoundTrip(req)
		if err == nil {
			var body []byte
			body, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err == nil && string(body) != "held" {
				err = fmt.Errorf("body=%q want held", body)
			}
		}
		held <- err
	}()
	<-holdArrived

	bodyReader, bodyWriter := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, rawURL+"/early", bodyReader)
	req.ContentLength = -1
	req.Trailer = http.Header{"X-Sum": nil}
	go func() { _, _ = bodyWriter.Write([]byte("abc")) }()
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != "early" {
		t.Fatalf("body=%q err=%v want early", body, err)
	}
	// Let the reset arrive before the client ends its body with the trailer.
	time.Sleep(200 * time.Millisecond)
	req.Trailer.Set("X-Sum", "abc-sum")
	_ = bodyWriter.Close()
	time.Sleep(200 * time.Millisecond)

	close(holdRelease)
	if err := <-held; err != nil {
		t.Fatalf("the other request on the connection failed: %v", err)
	}
	if got := conns.Load(); got != 1 {
		t.Fatalf("upstream connections=%d want 1", got)
	}
}

// Frames that were on their way when a request was cancelled are ignored.
func TestNativeHTTP2IgnoresFramesForCancelledStream(t *testing.T) {
	cancelled := make(chan struct{})
	rawURL := nativeHTTP2RawServerURL(t, func(fr *http2.Framer, streamID uint32) {
		close(cancelled)
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				t.Errorf("waiting for the reset: %v", err)
				return
			}
			if _, ok := frame.(*http2.RSTStreamFrame); ok {
				break
			}
		}
		nativeHTTP2RawWriteHeaders(t, fr, streamID, false, hpack.HeaderField{Name: ":status", Value: "200"})
		_ = fr.WriteData(streamID, false, []byte("late"))
		_ = fr.WriteRSTStream(streamID, http2.ErrCodeNo)
		next := nativeHTTP2RawReadRequestStream(t, fr)
		nativeHTTP2RawWriteHeaders(t, fr, next, true, hpack.HeaderField{Name: ":status", Value: "204"})
	})
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{MaxConnsPerHost: 1}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
	}
	defer rt.CloseIdleConnections()
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-cancelled
		cancel()
	}()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if _, err := rt.RoundTrip(req); !errors.Is(err, context.Canceled) {
		t.Fatalf("RoundTrip err=%v want context.Canceled", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	resp, err := rt.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("next request: response=%v err=%v want 204", resp, err)
	}
	_ = resp.Body.Close()
}

// Upstreams retire a connection with GOAWAY, or refuse a stream, while requests
// are on their way. Those requests were not processed and are sent again.
func TestNativeHTTP2SendsUnprocessedRequestAgain(t *testing.T) {
	refuse := map[string]func(*http2.Framer, uint32) error{
		"GOAWAY": func(fr *http2.Framer, streamID uint32) error { return fr.WriteGoAway(streamID-1, http2.ErrCodeNo, nil) },
		"REFUSED_STREAM": func(fr *http2.Framer, streamID uint32) error {
			return fr.WriteRSTStream(streamID, http2.ErrCodeRefusedStream)
		},
	}
	for name, refuse := range refuse {
		for _, tc := range []struct {
			name    string
			req     func(rawURL string) *http.Request
			want    string // body at the upstream
			wantErr bool
		}{
			{"no body", func(u string) *http.Request {
				req, _ := http.NewRequest(http.MethodGet, u, nil)
				return req
			}, "", false},
			{"HTTP/1 request without a body", func(u string) *http.Request {
				req, _ := http.NewRequest(http.MethodGet, u, io.NopCloser(strings.NewReader("")))
				req.ContentLength = -1
				return req
			}, "", false},
			{"body that can be read again", func(u string) *http.Request {
				req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader("hello"))
				return req
			}, "hello", false},
			{"body that cannot be read again", func(u string) *http.Request {
				// As the HTTP/2 and HTTP/3 servers report a body of unknown length.
				req, _ := http.NewRequest(http.MethodPost, u, io.NopCloser(strings.NewReader("hello")))
				req.ContentLength, req.ProtoMajor = -1, 2
				return req
			}, "", true},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var refused atomic.Bool
				got := make(chan string, 1)
				serve := func(t *testing.T, conn net.Conn) {
					defer conn.Close()
					fr := nativeHTTP2RawHandshakeWithSettings(t, conn)
					for {
						var streamID uint32
						for streamID == 0 {
							frame, err := fr.ReadFrame()
							if err != nil {
								return
							}
							if headers, ok := frame.(*http2.HeadersFrame); ok {
								streamID = headers.StreamID
							}
						}
						if !refused.Swap(true) {
							if err := refuse(fr, streamID); err != nil {
								t.Errorf("refuse: %v", err)
							}
							if name == "GOAWAY" {
								time.Sleep(50 * time.Millisecond)
								return
							}
							continue
						}
						var body []byte
						for {
							_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
							frame, err := fr.ReadFrame()
							if err != nil {
								break
							}
							if data, ok := frame.(*http2.DataFrame); ok {
								body = append(body, data.Data()...)
								if data.StreamEnded() {
									break
								}
							}
						}
						got <- string(body)
						nativeHTTP2RawWriteHeaders(t, fr, streamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
						time.Sleep(50 * time.Millisecond)
						return
					}
				}
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						go serve(t, conn)
					}
				}()
				rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
				if err != nil {
					t.Fatalf("buildProxyNativeHTTP2Transport: %v", err)
				}
				defer rt.CloseIdleConnections()
				resp, err := rt.RoundTrip(tc.req("http://" + ln.Addr().String()))
				if tc.wantErr {
					if err == nil {
						t.Fatal("a request whose body was read was sent again")
					}
					return
				}
				if err != nil || resp.StatusCode != http.StatusNoContent {
					t.Fatalf("response=%v err=%v want 204", resp, err)
				}
				_ = resp.Body.Close()
				if body := <-got; body != tc.want {
					t.Fatalf("upstream got body %q want %q", body, tc.want)
				}
			})
		}
	}
}

// The time that nativeHTTP2RotatingUpstream takes to answer a stream.
const nativeHTTP2RotatingUpstreamServiceTime = 300 * time.Microsecond

// nativeHTTP2RotatingUpstream answers the first limit streams of a connection,
// as nginx does with keepalive_requests. It then sends GOAWAY with the last
// stream that it processed, ignores the streams that follow and ends the
// connection. refused counts the streams that it ignored and conns the
// connections that it accepted.
func nativeHTTP2RotatingUpstream(t *testing.T, limit int) (rawURL string, refused, conns *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	refused, conns = new(atomic.Int64), new(atomic.Int64)
	serve := func(conn net.Conn) {
		defer conn.Close()
		fr := nativeHTTP2RawHandshake(t, conn)
		served, ended := 0, false
		var last uint32
		for {
			frame, err := fr.ReadFrame()
			if err != nil {
				return
			}
			headers, ok := frame.(*http2.HeadersFrame)
			if !ok {
				continue
			}
			if served == limit {
				refused.Add(1)
				if !ended {
					ended = true
					if err := fr.WriteGoAway(last, http2.ErrCodeNo, nil); err != nil {
						return
					}
					// The upstream ends the connection after it answered what it
					// accepted.
					_ = conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
				}
				continue
			}
			served++
			last = headers.StreamID
			time.Sleep(nativeHTTP2RotatingUpstreamServiceTime)
			var block bytes.Buffer
			enc := hpack.NewEncoder(&block)
			_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
			if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: headers.StreamID, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go serve(conn)
		}
	}()
	return "http://" + ln.Addr().String() + "/", refused, conns
}

// An upstream that ends a connection after a number of requests refuses the
// requests that are in flight at that moment. They must not all go to the
// session that is about to end, and every request must be answered.
func TestNativeHTTP2UpstreamThatRetiresConnectionsOften(t *testing.T) {
	const workers, perWorker, limit = 48, 100, 20
	rawURL, refused, conns := nativeHTTP2RotatingUpstream(t, limit)
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()
	rt.retryWait = time.Millisecond
	var failed atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWorker {
				req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
				resp, err := rt.RoundTrip(req)
				if err != nil {
					failed.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					failed.Add(1)
				}
			}
		}()
	}
	wg.Wait()
	requests := int64(workers * perWorker)
	// With the retries sent to the next oldest session, about 12 % of the
	// requests failed in this setup, and with the sessions used in turn a few at
	// most.
	if failed.Load()*20 > requests {
		t.Fatalf("%d of %d requests failed (the upstream refused %d streams on %d connections)", failed.Load(), requests, refused.Load(), conns.Load())
	}
}

func TestNativeHTTP2RetryPause(t *testing.T) {
	const wait = time.Second
	for attempt, base := range []time.Duration{0, wait, 2 * wait, 4 * wait, 8 * wait, 16 * wait, 32 * wait} {
		for range 50 {
			if got := nativeHTTP2RetryPause(wait, attempt); got < base || got > base+base/10 {
				t.Fatalf("pause after attempt %d is %v, want %v to %v", attempt, got, base, base+base/10)
			}
		}
	}

	// An upstream that refuses everything must not hold a request for long.
	var total time.Duration
	for attempt := range nativeHTTP2MaxRetries {
		total += nativeHTTP2RetryPause(nativeHTTP2RetryWait, attempt)
	}
	if total >= time.Second {
		t.Fatalf("the pauses before the retries add up to %v, want less than 1s", total)
	}
}

// nativeHTTP2RefusingUpstream refuses every stream with REFUSED_STREAM, or
// with GOAWAY when goAway is set, and reports each one on refusals.
func nativeHTTP2RefusingUpstream(t *testing.T, goAway *http2.ErrCode) (rawURL string, refusals chan uint32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	refusals = make(chan uint32, 64)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				fr := nativeHTTP2RawHandshake(t, conn)
				for {
					frame, err := fr.ReadFrame()
					if err != nil {
						return
					}
					headers, ok := frame.(*http2.HeadersFrame)
					if !ok {
						continue
					}
					// Counted first: the client can be done before the write returns.
					refusals <- headers.StreamID
					if goAway != nil {
						err = fr.WriteGoAway(0, *goAway, nil)
					} else {
						err = fr.WriteRSTStream(headers.StreamID, http2.ErrCodeRefusedStream)
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return "http://" + ln.Addr().String() + "/", refusals
}

// Requests that the upstream did not process are sent again seven times and
// then fail.
func TestNativeHTTP2UnprocessedRequestRetryLimit(t *testing.T) {
	rawURL, refusals := nativeHTTP2RefusingUpstream(t, nil)
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()
	rt.retryWait = time.Millisecond
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	if _, err := rt.RoundTrip(req); !nativeHTTP2RequestUnprocessed(err) {
		t.Fatalf("err = %v, want the refusal of the last attempt", err)
	}
	if got := len(refusals); got != 8 {
		t.Fatalf("the upstream saw %d attempts, want 8", got)
	}
}

// A request that waits to be sent again leaves when its context ends.
func TestNativeHTTP2RetryPauseEndsWithContext(t *testing.T) {
	rawURL, refusals := nativeHTTP2RefusingUpstream(t, nil)
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()
	rt.retryWait = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		_, err := rt.RoundTrip(req)
		done <- err
	}()
	// The first retry follows at once. The pause is after the second refusal.
	<-refusals
	<-refusals
	cancel()
	// The context may also end just before the pause; then the request fails
	// with the refusal. Without the check of the context it would wait an hour.
	if err := <-done; !errors.Is(err, context.Canceled) && !nativeHTTP2RequestUnprocessed(err) {
		t.Fatalf("err = %v, want context.Canceled or the refusal", err)
	}
	if got := len(refusals); got != 0 {
		t.Fatalf("%d more attempts after the context ended", got)
	}
}

// The first request of a connection is not sent again after an error: x/net
// does not, because a new connection is not likely to be better.
func TestNativeHTTP2GoAwayWithErrorOnFirstStream(t *testing.T) {
	for _, code := range []http2.ErrCode{http2.ErrCodeNo, http2.ErrCodeInternal} {
		t.Run(code.String(), func(t *testing.T) {
			rawURL, refusals := nativeHTTP2RefusingUpstream(t, &code)
			rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.CloseIdleConnections()
			rt.retryWait = time.Millisecond
			req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
			_, err = rt.RoundTrip(req)
			want := 8
			if code != http2.ErrCodeNo {
				want = 1
			}
			if got := len(refusals); got != want || err == nil {
				t.Fatalf("attempts = %d err = %v, want %d attempts and an error", got, err, want)
			}
		})
	}
}

// An upstream may end a connection before a request reaches it. The request
// may or may not have been processed, so it is sent again only as net/http
// does: the connection was used before, the request has no body, and its method
// is safe or the client marked it as idempotent. Then it is sent once.
func TestNativeHTTP2SendsRequestAgainAfterConnectionEnded(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		header string
		body   string
		reused bool
		again  bool
		hints  bool // the upstream sends 103 before the connection ends
	}{
		{"GET on a used connection", http.MethodGet, "", "", true, true, false},
		{"HEAD on a used connection", http.MethodHead, "", "", true, true, false},
		{"GET on a new connection", http.MethodGet, "", "", false, false, false},
		{"POST", http.MethodPost, "", "", true, false, false},
		{"POST with a body", http.MethodPost, "", "x", true, false, false},
		{"POST with an idempotency key", http.MethodPost, "Idempotency-Key", "", true, true, false},
		{"PUT", http.MethodPut, "", "", true, false, false},
		{"GET with a body", http.MethodGet, "", "x", true, false, false},
		{"GET after an informational response", http.MethodGet, "", "", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			// The first connection ends at the stream that is under test: the
			// second one after a request that used it, else the first.
			endAt := 1
			if tc.reused {
				endAt = 2
			}
			streams := make(chan uint32, 8)
			go func() {
				for first := true; ; first = false {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					go func(first bool) {
						defer conn.Close()
						fr := nativeHTTP2RawHandshake(t, conn)
						count := 0
						for {
							frame, err := fr.ReadFrame()
							if err != nil {
								return
							}
							headers, ok := frame.(*http2.HeadersFrame)
							if !ok {
								continue
							}
							count++
							streams <- headers.StreamID
							if first && count == endAt {
								if tc.hints {
									nativeHTTP2RawWriteHeaders(t, fr, headers.StreamID, false, hpack.HeaderField{Name: ":status", Value: "103"})
								}
								return
							}
							nativeHTTP2RawWriteHeaders(t, fr, headers.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
						}
					}(first)
				}
			}()
			rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
			if err != nil {
				t.Fatal(err)
			}
			defer rt.CloseIdleConnections()
			rt.retryWait = time.Millisecond
			rawURL := "http://" + ln.Addr().String() + "/"
			if tc.reused {
				req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				<-streams
			}
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, _ := http.NewRequest(tc.method, rawURL, body)
			if tc.header != "" {
				req.Header.Set(tc.header, "key")
			}
			resp, err := rt.RoundTrip(req)
			if tc.again {
				if err != nil || resp.StatusCode != http.StatusNoContent {
					t.Fatalf("response = %v, err = %v, want 204", resp, err)
				}
				_ = resp.Body.Close()
			} else if err == nil {
				t.Fatal("the request was sent again")
			}
			want := 1
			if tc.again {
				want = 2
			}
			if got := len(streams); got != want {
				t.Fatalf("the upstream saw %d attempts, want %d", got, want)
			}
		})
	}
}

// A new request tries the sessions to an upstream oldest first. A request that
// is sent again starts at the next session each time, so that the requests that
// one session refused do not all go to the session that the upstream ends next.
func TestNativeHTTP2SessionOrder(t *testing.T) {
	rt := &nativeHTTP2Transport{sessions: map[nativeHTTP2ConnKey][]*nativeHTTP2Session{}}
	key := nativeHTTP2ConnKey{address: "upstream.test:80"}
	if got := rt.snapshotSessions(key, true); len(got) != 0 {
		t.Fatalf("sessions of an unknown upstream: %v", got)
	}
	list := []*nativeHTTP2Session{{}, {}, {}}
	rt.sessions[key] = list
	for range 4 {
		if got := rt.snapshotSessions(key, false); got[0] != list[0] || got[1] != list[1] || got[2] != list[2] {
			t.Fatalf("a new request does not try the oldest session first: %v", got)
		}
	}
	for i := range 7 {
		got := rt.snapshotSessions(key, true)
		for j := range list {
			if got[j] != list[(i+j)%len(list)] {
				t.Fatalf("request %d that is sent again tries %v, want the sessions from %d on", i, got, i%len(list))
			}
		}
	}
}

// A request that the Gateway sends again after GOAWAY is still one request to
// the upstream: one attempt in the transport metrics, no failure in the passive
// health record, and nothing left in flight.
func TestProxyUnprocessedRequestSentAgainIsCountedOnce(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		// The first connection ends the first request with GOAWAY before it
		// processed anything. The next ones answer.
		for first := true; ; first = false {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(first bool) {
				defer conn.Close()
				fr := nativeHTTP2RawHandshake(t, conn)
				for {
					frame, err := fr.ReadFrame()
					if err != nil {
						return
					}
					headers, ok := frame.(*http2.HeadersFrame)
					if !ok {
						continue
					}
					if first {
						_ = fr.WriteGoAway(0, http2.ErrCodeNo, nil)
						continue
					}
					nativeHTTP2RawWriteHeaders(t, fr, headers.StreamID, true, hpack.HeaderField{Name: ":status", Value: "204"})
				}
			}(first)
		}
	}()
	raw := `{
  "upstreams": [{ "name": "a", "url": ` + strconv.Quote("http://"+ln.Addr().String()) + `, "weight": 1, "enabled": true, "http2_mode": "h2c_prior_knowledge" }],
  "default_route": {"name":"fallback","action":{"upstream":"a"}},
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30
}`
	importProxyRuntimeDBForTest(t, raw)
	initProxyRuntimeForShortBodyTest(t, raw)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	front := httptest.NewServer(r)
	defer front.Close()
	resp, err := http.Get(front.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	var attempts, errors uint64
	for _, u := range ProxyTransportMetricsSnapshot().Upstreams {
		attempts += u.RequestsTotal
		errors += u.ErrorsTransportTotal
	}
	_, _, _, health, _ := ProxyRulesSnapshot()
	inflight := 0
	for _, b := range health.Backends {
		inflight += b.InFlight
	}
	if failures, open := proxyBackendHealthForTest(t); attempts != 1 || errors != 0 || failures != 0 || open || inflight != 0 {
		t.Fatalf("attempts=%d transport errors=%d passive failures=%d open circuit=%v in flight=%d, want 1, 0, 0, none and 0", attempts, errors, failures, open, inflight)
	}
}

func nativeHTTP2PoolForTest(t *testing.T) (*nativeHTTP2Transport, *nativeHTTP2Session, *http.Request) {
	t.Helper()
	rt, err := buildProxyNativeHTTP2Transport(normalizeProxyRulesConfig(ProxyRulesConfig{MaxConnsPerHost: 1}), proxyTransportProfile{}, proxyHTTP2ModeH2C)
	if err != nil {
		t.Fatal(err)
	}
	conn, peer := net.Pipe()
	key := nativeHTTP2ConnKey{address: "upstream.test:80"}
	s := newNativeHTTP2Session(rt, key, conn)
	rt.active[key] = 1
	t.Cleanup(func() {
		s.closeWithError(io.EOF)
		_ = peer.Close()
	})
	return rt, s, httptest.NewRequest(http.MethodGet, "http://upstream.test/", nil)
}

func TestNativeHTTP2NewSessionWakesWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt, s, req := nativeHTTP2PoolForTest(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		const waiters = 3
		streams := make(chan *nativeHTTP2Stream, waiters)
		for range waiters {
			go func() {
				st, _ := rt.acquireStream(ctx, s.key, "", req.Clone(ctx), false)
				streams <- st
			}()
		}
		synctest.Wait()
		if len(rt.waiters[s.key]) != waiters {
			t.Fatal("requests did not wait for the connection")
		}
		first, err := rt.openFirstStream(ctx, s, req)
		if err != nil || first == nil || first.id != 1 {
			t.Fatalf("first stream=%v err=%v", first, err)
		}
		synctest.Wait()
		if len(streams) != waiters || len(rt.waiters[s.key]) != 0 {
			t.Fatal("requests still waiting for an available stream")
		}
		for range waiters {
			if st := <-streams; st == nil || st.session != s || st.id == first.id {
				t.Fatalf("unexpected shared stream: %v", st)
			}
		}
	})
}

func TestNativeHTTP2SettingsWakeWaiters(t *testing.T) {
	rt, s, req := nativeHTTP2PoolForTest(t)
	s.remoteMaxStreams = 1
	if _, err := rt.openFirstStream(t.Context(), s, req); err != nil {
		t.Fatal(err)
	}
	s.writeFr = http2.NewFramer(io.Discard, nil)
	s.wg.Add(1)
	go s.writerLoop()
	defer func() {
		s.closeWithError(io.EOF)
		s.wg.Wait()
	}()
	first, _, _ := rt.reserveSessionOrWait(t.Context(), s.key)
	second, _, _ := rt.reserveSessionOrWait(t.Context(), s.key)
	var buf bytes.Buffer
	fr := http2.NewFramer(&buf, &buf)
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 3}); err != nil {
		t.Fatal(err)
	}
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.handleFrame(frame); err != nil {
		t.Fatal(err)
	}
	for _, waiter := range []chan struct{}{first, second} {
		select {
		case <-waiter:
		default:
			t.Fatal("waiter did not see the increase in stream capacity")
		}
	}
}

func TestNativeHTTP2StreamAvailableBeforeWait(t *testing.T) {
	rt, s, req := nativeHTTP2PoolForTest(t)
	s.remoteMaxStreams = 1
	st, err := rt.openFirstStream(t.Context(), s, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.openStream(t.Context(), req); ok || err != nil {
		t.Fatalf("open on full session: ok=%t err=%v", ok, err)
	}
	s.releaseStream(st, nil)
	waiter, dial, err := rt.reserveSessionOrWait(t.Context(), s.key)
	if err != nil || dial || waiter != nil {
		t.Fatalf("missed a stream released before waiting: waiter=%v dial=%t err=%v", waiter, dial, err)
	}
}

func TestNativeHTTP2SessionPrivateUntilFirstStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt, s, req := nativeHTTP2PoolForTest(t)
		s.remoteMaxStreams = 1
		s.openSem <- struct{}{}
		result := make(chan *nativeHTTP2Stream, 1)
		go func() {
			st, _ := rt.openFirstStream(t.Context(), s, req)
			result <- st
		}()
		synctest.Wait()
		visible := rt.snapshotSessions(s.key, false)
		<-s.openSem
		st := <-result
		if len(visible) != 0 || st == nil || st.id != 1 || len(rt.snapshotSessions(s.key, false)) != 1 {
			t.Fatal("session was not published with its first stream reserved")
		}
	})
}

func TestNativeHTTP2GoAwayReleasesConnectionSlot(t *testing.T) {
	for _, idle := range []bool{true, false} {
		t.Run(fmt.Sprintf("idle=%t", idle), func(t *testing.T) {
			rt, s, req := nativeHTTP2PoolForTest(t)
			st, err := rt.openFirstStream(t.Context(), s, req)
			if err != nil {
				t.Fatal(err)
			}
			if idle {
				s.releaseStream(st, nil)
			} else {
				st.markLocalClosed()
				st.body.write([]byte("ok"))
				st.markRemoteClosed()
				st.body.end(nil)
			}
			var buf bytes.Buffer
			fr := http2.NewFramer(&buf, &buf)
			if err := fr.WriteGoAway(st.id, http2.ErrCodeNo, nil); err != nil {
				t.Fatal(err)
			}
			frame, err := fr.ReadFrame()
			if err != nil {
				t.Fatal(err)
			}
			if err := s.handleFrame(frame); err != nil {
				t.Fatal(err)
			}
			if !idle {
				if s.isClosed() {
					t.Fatal("connection closed with a live stream")
				}
				body, err := io.ReadAll(&nativeHTTP2ResponseBody{stream: st})
				if err != nil || string(body) != "ok" {
					t.Fatalf("body=%q err=%v", body, err)
				}
			}
			if !s.isClosed() || len(rt.active) != 0 || len(rt.sessions) != 0 {
				t.Fatal("drained connection held its slot after GOAWAY")
			}
		})
	}
}

func TestNativeHTTP2RetiredTransportRejectsUnsendableRequest(t *testing.T) {
	for _, retired := range []bool{false, true} {
		rt, s, req := nativeHTTP2PoolForTest(t)
		if retired {
			rt.CloseIdleConnections()
		}
		req.Host = "invalid host"
		if _, err := rt.openFirstStream(t.Context(), s, req); !isNativeRequestBuildError(err) {
			t.Fatalf("expected request build error, got %v", err)
		}
		if s.isClosed() != retired || (len(rt.active) == 0) != retired || (len(rt.sessions) == 0) != retired {
			t.Fatalf("retired=%t closed=%t active=%v", retired, s.isClosed(), rt.active)
		}
	}
}

type nativeHTTP2CloseGate struct {
	net.Conn
	started chan struct{}
	release chan struct{}
}

func (c *nativeHTTP2CloseGate) Close() error {
	close(c.started)
	<-c.release
	return c.Conn.Close()
}

func TestNativeHTTP2RetireWhileOpeningStream(t *testing.T) {
	rt, s, req := nativeHTTP2PoolForTest(t)
	conn, peer := net.Pipe()
	defer peer.Close()
	gate := &nativeHTTP2CloseGate{Conn: conn, started: make(chan struct{}), release: make(chan struct{})}
	first := newNativeHTTP2Session(rt, s.key, gate)
	rt.active[s.key]++
	if !rt.addSession(s.key, first) || !rt.addSession(s.key, s) {
		t.Fatal("idle sessions were not registered")
	}
	done := make(chan struct{})
	go func() {
		rt.CloseIdleConnections()
		close(done)
	}()
	<-gate.started
	st, ok, err := s.tryOpenStream(req)
	close(gate.release)
	<-done
	if err != nil || ok && s.isClosed() {
		t.Fatalf("retirement interrupted a new stream: opened=%t closed=%t err=%v", ok, s.isClosed(), err)
	}
	if ok {
		s.releaseStream(st, nil)
	}
	if !s.isClosed() || len(rt.active) != 0 {
		t.Fatal("retired connection stayed open")
	}
}

func TestNativeHTTP2IdleSessionExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rt, s, req := nativeHTTP2PoolForTest(t)
		st, err := rt.openFirstStream(t.Context(), s, req)
		if err != nil {
			t.Fatal(err)
		}
		s.releaseStream(st, nil)
		time.Sleep(rt.idleWait - time.Nanosecond)
		st, ok, err := s.openStream(t.Context(), req)
		if err != nil || !ok {
			t.Fatalf("reuse: ok=%t err=%v", ok, err)
		}
		time.Sleep(2 * rt.idleWait)
		if s.isClosed() {
			t.Fatal("active session expired")
		}
		s.releaseStream(st, nil)
		time.Sleep(rt.idleWait - time.Nanosecond)
		if s.isClosed() {
			t.Fatal("reused session expired early")
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !s.isClosed() || len(rt.active) != 0 || len(rt.sessions) != 0 {
			t.Fatal("idle session held its slot past the timeout")
		}
	})
}

func TestNativeHTTP2FirstStreamFailureReleasesSlot(t *testing.T) {
	for _, reason := range []string{"closed", "zero capacity", "canceled"} {
		t.Run(reason, func(t *testing.T) {
			rt, s, req := nativeHTTP2PoolForTest(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch reason {
			case "closed":
				s.closeWithError(io.EOF)
			case "zero capacity":
				s.remoteMaxStreams = 0
				s.reusable = false
			case "canceled":
				rt.CloseIdleConnections()
				s.openSem <- struct{}{}
				cancel()
			}
			st, err := rt.openFirstStream(ctx, s, req)
			if st != nil || (err == nil) != (reason == "closed") || reason == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("stream=%v err=%v", st, err)
			}
			if !s.isClosed() || len(rt.active) != 0 || len(rt.sessions) != 0 {
				t.Fatal("failed first stream held the connection slot")
			}
		})
	}
}

func TestNativeHTTP2ConnectionEOFDuringResponse(t *testing.T) {
	for _, complete := range []bool{false, true} {
		t.Run(fmt.Sprintf("complete=%t", complete), func(t *testing.T) {
			rt, s, req := nativeHTTP2PoolForTest(t)
			st, err := rt.openFirstStream(t.Context(), s, req)
			if err != nil {
				t.Fatal(err)
			}
			st.markLocalClosed()
			st.body.write([]byte("part"))
			wantErr := io.ErrUnexpectedEOF
			if complete {
				st.markRemoteClosed()
				st.body.end(nil)
				wantErr = nil
			}
			s.closeWithError(io.EOF)
			close(s.done)
			body := &nativeHTTP2ResponseBody{stream: st}
			defer body.Close()
			if data, err := io.ReadAll(body); string(data) != "part" || !errors.Is(err, wantErr) {
				t.Fatalf("data=%q err=%v want %v", data, err, wantErr)
			}
		})
	}
}
