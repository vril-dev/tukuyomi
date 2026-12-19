package proxyerror

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestResponseZeroValueWritesBadGateway(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.test/app", nil)
	rec := httptest.NewRecorder()

	Response{}.Write(rec, req)

	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("unexpected status: %d", res.StatusCode)
	}
	if !strings.Contains(string(body), "Bad Gateway") {
		t.Fatalf("unexpected body: %q", string(body))
	}
}

func TestResponseWritesCustomHTMLForHTMLRequests(t *testing.T) {
	tmp := t.TempDir()
	htmlPath := filepath.Join(tmp, "proxy-error.html")
	htmlBody := "<html><body><h1>maintenance</h1></body></html>"
	if err := os.WriteFile(htmlPath, []byte(htmlBody), 0o644); err != nil {
		t.Fatalf("write html: %v", err)
	}
	resp, err := New(Config{HTMLFile: htmlPath})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.test/app", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	resp.Write(rec, req)

	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unexpected status: %d", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unexpected content-type: %q", ct)
	}
	if string(body) != htmlBody {
		t.Fatalf("unexpected body: %q", string(body))
	}
}

func TestResponseRedirectsOnlySafeMethods(t *testing.T) {
	resp, err := New(Config{RedirectURL: "/maintenance"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		req := httptest.NewRequest(method, "http://example.test/app", nil)
		rec := httptest.NewRecorder()
		resp.Write(rec, req)
		res := rec.Result()
		res.Body.Close()
		if res.StatusCode != http.StatusFound {
			t.Fatalf("%s unexpected status: %d", method, res.StatusCode)
		}
		if got := res.Header.Get("Location"); got != "/maintenance" {
			t.Fatalf("%s unexpected location: %q", method, got)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.test/app", nil)
	rec := httptest.NewRecorder()
	resp.Write(rec, req)
	res := rec.Result()
	res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("POST unexpected status: %d", res.StatusCode)
	}
	if got := res.Header.Get("Location"); got != "" {
		t.Fatalf("POST unexpected location: %q", got)
	}
}

func TestNewRejectsInvalidConfiguration(t *testing.T) {
	tmp := t.TempDir()
	htmlPath := filepath.Join(tmp, "proxy-error.html")
	if err := os.WriteFile(htmlPath, []byte("body"), 0o644); err != nil {
		t.Fatalf("write html: %v", err)
	}

	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "exclusive",
			cfg:  Config{HTMLFile: htmlPath, RedirectURL: "/maintenance"},
		},
		{
			name: "unsupported scheme",
			cfg:  Config{RedirectURL: "javascript:alert(1)"},
		},
		{
			name: "relative without slash",
			cfg:  Config{RedirectURL: "maintenance"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestNewReadsOnlyHTMLFilesOfBoundedSize(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, size int) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(strings.Repeat("a", size)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := func(name, target string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	fifo := filepath.Join(dir, "fifo.html")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dir.html"), 0o700); err != nil {
		t.Fatal(err)
	}
	plain := write("plain.txt", 1)
	page := write("page.html", 1)
	for _, tc := range []struct {
		name string
		path string
		ok   bool
	}{
		{"html", page, true},
		{"htm", write("page.htm", 1), true},
		{"upper case", write("PAGE.HTML", 1), true},
		{"empty", write("empty.html", 0), true},
		{"exactly 1 MiB", write("limit.html", maxHTMLFileBytes), true},
		{"over 1 MiB", write("big.html", maxHTMLFileBytes+1), false},
		{"other extension", plain, false},
		{"no extension", write("page", 1), false},
		{"extension after the name", write("page.html.txt", 1), false},
		{"trailing slash", page + "/", false},
		{"link to html", link("ok.html", page), true},
		{"link to other extension", link("bad.html", plain), false},
		{"link to a link to other extension", link("bad2.html", filepath.Join(dir, "bad.html")), false},
		{"link with other extension", link("link.txt", page), false},
		{"directory", filepath.Join(dir, "dir.html"), false},
		{"fifo", fifo, false},
		{"device", "/dev/null", false},
		{"link to device", link("null.html", "/dev/null"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				_, err := New(Config{HTMLFile: tc.path})
				done <- err
			}()
			select {
			case err := <-done:
				if (err == nil) != tc.ok {
					t.Fatalf("New(%q) err=%v want ok=%t", tc.path, err, tc.ok)
				}
				if err != nil && !strings.Contains(err.Error(), "error_html_file") {
					t.Fatalf("error does not name the setting: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("New(%q) blocked", tc.path)
			}
		})
	}
}

func TestNewDoesNotRevealOtherFilesThroughTheName(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "secret.conf")
	if err := os.WriteFile(existing, []byte("password=hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, existsErr := New(Config{HTMLFile: existing})
	_, missingErr := New(Config{HTMLFile: filepath.Join(dir, "missing.conf")})
	_, noDirErr := New(Config{HTMLFile: filepath.Join(dir, "no", "such", "dir.conf")})
	if existsErr == nil || missingErr == nil || noDirErr == nil {
		t.Fatalf("errors: %v %v %v", existsErr, missingErr, noDirErr)
	}
	if existsErr.Error() != missingErr.Error() || existsErr.Error() != noDirErr.Error() {
		t.Fatalf("messages differ: %q %q %q", existsErr, missingErr, noDirErr)
	}
	if strings.Contains(existsErr.Error(), "hunter2") || strings.Contains(existsErr.Error(), dir) {
		t.Fatalf("message names the file or its content: %v", existsErr)
	}
}
