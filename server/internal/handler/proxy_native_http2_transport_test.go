package handler

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
