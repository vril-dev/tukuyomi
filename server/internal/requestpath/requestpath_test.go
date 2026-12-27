package requestpath

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestCanonical(t *testing.T) {
	tests := []struct {
		escaped string
		want    string
	}{
		{"", "/"},
		{"/", "/"},
		{"/admin", "/admin"},
		{"/admin/", "/admin/"},
		{"/a/b/c.txt", "/a/b/c.txt"},
		{"/.well-known/acme-challenge/x", "/.well-known/acme-challenge/x"},
		{"/a/..b/c", "/a/..b/c"},
		{"//admin", "/admin"},
		{"/admin//", "/admin/"},
		{"/a//b///c", "/a/b/c"},
		{"/./admin", "/admin"},
		{"/x/../admin", "/admin"},
		{"/x/%2e%2e/admin", "/admin"},
		{"/x/%2E%2E/admin", "/admin"},
		{"/x/.%2e/admin", "/admin"},
		{"/admin/.", "/admin/"},
		{"/admin/..", "/"},
		{"/../admin", "/admin"},
		{"/../../admin", "/admin"},
		{"/admin;x=1", "/admin"},
		{"/admin;x=1/y;z", "/admin/y"},
		{"/admin/..;/x", "/x"},
		{"/;x/a", "/a"},
		{"/%61dmin", "/admin"},
		{"/admin%2fx", "/admin/x"},
		{"/admin%2Fx", "/admin/x"},
		{"/%2fadmin", "/admin"},
		{"/x/..%2fadmin", "/admin"},
		{"/x/%2e%2e%2fadmin", "/admin"},
		{"/admin%5cx", "/admin/x"},
		{"/x%5c..%5cadmin", "/admin"},
		{`/x\..\admin`, "/admin"},
		{"/admin%3bx/y", "/admin/y"},
		// An escape is decoded once: the result keeps what was escaped twice.
		{"/admin%252fx", "/admin%2fx"},
		{"/%252e%252e/admin", "/%2e%2e/admin"},
		{"/api/%252e%252e/wp-admin/admin-ajax.php", "/api/%2e%2e/wp-admin/admin-ajax.php"},
		{"/ADMIN", "/ADMIN"},
		{"/admin%20", "/admin "},
		{"/admin%00", "/admin\x00"},
		{"/admin%ff", "/admin\xff"},
		{"/admin%", "/admin%"},
		{"/admin%2", "/admin%2"},
		{"/admin%zz", "/admin%zz"},
		{"/a%2fb/../c", "/a/c"},
		{"/a/b/../../../c", "/c"},
		{"*", "*"},
	}
	for _, tc := range tests {
		got := Canonical(tc.escaped)
		if got != tc.want {
			t.Errorf("Canonical(%q) = %q, want %q", tc.escaped, got, tc.want)
		}
		if again := Canonical(got); tc.escaped != "*" && !strings.Contains(got, "%") && again != got {
			// A result that still holds a "%" came from an escape written twice
			// and is read again as text; every other result is stable.
			t.Errorf("Canonical(%q) = %q is not stable: %q", tc.escaped, got, again)
		}
	}
}

func TestCanonicalNeedsNoAllocationWhenCanonical(t *testing.T) {
	for _, p := range []string{"/", "/admin", "/a/b/c.txt", "/a/b/", "/.well-known/x", "/a/..b"} {
		p := p
		if got := Canonical(p); got != p {
			t.Fatalf("Canonical(%q) = %q", p, got)
		}
		if n := testing.AllocsPerRun(100, func() { _ = Canonical(p) }); n != 0 {
			t.Errorf("Canonical(%q) allocates %v times", p, n)
		}
	}
}

func TestFromURL(t *testing.T) {
	parse := func(target string) *url.URL {
		t.Helper()
		u, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	tests := []struct {
		target    string
		literal   string
		canonical string
		settled   string
	}{
		{"/admin", "/admin", "/admin", "/admin"},
		{"/a%2Fb", "/a/b", "/a/b", "/a/b"},
		{"//admin", "//admin", "/admin", "/admin"},
		{"/x/%2e%2e/admin", "/x/../admin", "/admin", "/admin"},
		{"/admin%3fx?y=1", "/admin?x", "/admin?x", "/admin?x"},
		{"/admin%23x", "/admin#x", "/admin#x", "/admin#x"},
		{"http://example.com", "/", "/", "/"},
		{"http://example.com//admin", "//admin", "/admin", "/admin"},
		// An escape written twice stays text in the canonical reading and is
		// decoded in the settled one.
		{"/admin%252fx", "/admin%2fx", "/admin%2fx", "/admin/x"},
		{"/a/%252e%252e/b", "/a/%2e%2e/b", "/a/%2e%2e/b", "/b"},
		{"/a/%25252e%25252e/b", "/a/%252e%252e/b", "/a/%252e%252e/b", "/b"},
		{"/100%25", "/100%", "/100%", "/100%"},
		{"/a%2541b", "/a%41b", "/a%41b", "/aAb"},
	}
	for _, tc := range tests {
		got := FromURL(parse(tc.target))
		if got.Literal != tc.literal || got.Canonical != tc.canonical || got.Settled != tc.settled {
			t.Errorf("FromURL(%q) = %+v, want literal %q canonical %q settled %q", tc.target, got, tc.literal, tc.canonical, tc.settled)
		}
	}
	if got := FromURL(nil); got != (Paths{}) {
		t.Errorf("FromURL(nil) = %+v", got)
	}
}

func TestFromURLNeedsNoAllocationForACanonicalPath(t *testing.T) {
	u := &url.URL{Path: "/api/v1/users/7"}
	if n := testing.AllocsPerRun(100, func() { _ = FromURL(u) }); n != 0 {
		t.Errorf("FromURL allocates %v times", n)
	}
}

// A path of nested escapes costs a bounded number of passes.
func TestFromURLBoundsTheSettling(t *testing.T) {
	u := &url.URL{Path: "/a/" + strings.Repeat("%25", 1<<12) + "2e"}
	p := FromURL(u)
	if !strings.HasPrefix(p.Settled, "/a/") {
		t.Errorf("Settled = %.20q", p.Settled)
	}
}

func TestPathsAnyAll(t *testing.T) {
	two := Paths{Literal: "//a", Canonical: "/a", Settled: "/a"}
	same := Paths{Literal: "/a", Canonical: "/a", Settled: "/a"}
	three := Paths{Literal: "/%2e", Canonical: "/%2e", Settled: "/."}
	is := func(want string) func(string) bool {
		return func(p string) bool { return p == want }
	}
	if !two.Any(is("//a")) || !two.Any(is("/a")) || two.Any(is("/b")) {
		t.Error("Any must accept a match of either reading")
	}
	if two.All(is("//a")) || two.All(is("/a")) || !same.All(is("/a")) {
		t.Error("All must need both readings")
	}
	if !three.Any(is("/.")) || three.All(is("/%2e")) || three.All(is("/.")) {
		t.Error("the settled reading counts when it differs")
	}
	calls := 0
	same.Any(func(string) bool { calls++; return false })
	same.All(func(string) bool { calls++; return true })
	if calls != 2 {
		t.Errorf("a path that reads the same must be matched once, got %d calls", calls)
	}
}

func FuzzCanonical(f *testing.F) {
	for _, seed := range []string{"/", "/a/../b", "//x", `/a\b`, "/a%2fb", "/a;b/c", "/%", "/%%2e%2e/", "*", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := Canonical(s)
		if s != "" && s[0] != '/' {
			if got != s {
				t.Fatalf("Canonical(%q) = %q, want the input", s, got)
			}
			return
		}
		if got == "" || got[0] != '/' {
			t.Fatalf("Canonical(%q) = %q does not start with a slash", s, got)
		}
		if strings.Contains(got, "//") || strings.ContainsAny(got, `\;`) {
			t.Fatalf("Canonical(%q) = %q holds an empty segment, a backslash or a parameter", s, got)
		}
		for _, segment := range strings.Split(got, "/") {
			if segment == "." || segment == ".." {
				t.Fatalf("Canonical(%q) = %q holds a dot segment", s, got)
			}
		}
		if len(got) > len(s)+1 {
			t.Fatalf("Canonical(%q) = %q is longer than the input", s, got)
		}
	})
}

func TestRefusal(t *testing.T) {
	tests := []struct {
		method string
		target string
		want   string
	}{
		{"GET", "/", ""},
		{"GET", "/admin", ""},
		{"GET", "http://example.com", ""},
		{"GET", "http://example.com?x=1", ""},
		{"OPTIONS", "*", ""},
		{"GET", "*", RefusalAsteriskTarget},
		{"POST", "*", RefusalAsteriskTarget},

		{"GET", "/x/../admin", RefusalDotSegment},
		{"OPTIONS", "/x/../admin", RefusalDotSegment},
		{"GET", "/./admin", RefusalDotSegment},
		{"GET", "/admin/.", RefusalDotSegment},
		{"GET", "/admin/..", RefusalDotSegment},
		{"GET", "/x/%2e%2e/admin", RefusalDotSegment},
		{"GET", "/x/.%2E/admin", RefusalDotSegment},
		{"GET", "/x/..%2fadmin", RefusalDotSegment},
		{"GET", "/x%2F..%2Fadmin", RefusalDotSegment},
		{"GET", "/x/..%5cadmin", RefusalDotSegment},
		{"GET", `/x\..\admin`, RefusalDotSegment},
		{"GET", "/x/..;/admin", RefusalDotSegment},
		{"GET", "/x/..;a=1/admin", RefusalDotSegment},
		{"GET", "/x/.;/admin", RefusalDotSegment},
		{"GET", "/x/%2e%2e%3b/admin", RefusalDotSegment},
		// The same, with the escape written twice or more.
		{"GET", "/x/%252e%252e/admin", RefusalDotSegment},
		{"GET", "/x/%25252e%25252e/admin", RefusalDotSegment},
		{"GET", "/x/..%252fadmin", RefusalDotSegment},
		{"GET", "/x%252f..%252fadmin", RefusalDotSegment},
		{"GET", "/x/%252e%252e%253b/admin", RefusalDotSegment},

		{"GET", "/a%00", RefusalControlCharacter},
		{"GET", "/a%09b", RefusalControlCharacter},
		{"GET", "/a%0d%0ab", RefusalControlCharacter},
		{"GET", "/a%7f", RefusalControlCharacter},

		// In use, or a name that only looks like a dot segment.
		{"GET", "//admin", ""},
		{"GET", "/a%2Fb", ""},
		{"GET", "/a%5Cb", ""},
		{"GET", "/admin;jsessionid=1", ""},
		{"GET", "/files/a;v=1.2", ""},
		{"GET", "/a;x=../b", ""},
		{"GET", "/.well-known/acme-challenge/x", ""},
		{"GET", "/a..", ""},
		{"GET", "/a/..b", ""},
		{"GET", "/a/...", ""},
		{"GET", "/a%20", ""},
		{"GET", "/a%C2%A0", ""},
		{"GET", "/%E3%81%82", ""},
		{"GET", "/a%ff", ""},
		{"GET", "/f/100%25", ""},
		{"GET", "/f/100%2525", ""},
		{"GET", "/f/v1%252e2", ""},
		{"GET", "/a%250ab", ""},
		{"GET", "/fetch/https%3A%2F%2Fexample.com%2Fa..b", ""},
		{"GET", "/fetch/https%253A%252F%252Fexample.com%252Fb.png", ""},
	}
	for _, tc := range tests {
		u, err := url.ParseRequestURI(tc.target)
		if err != nil {
			t.Fatal(err)
		}
		if got := Refusal(tc.method, u); got != tc.want {
			t.Errorf("Refusal(%s, %q) = %q, want %q", tc.method, tc.target, got, tc.want)
		}
	}
	if got := Refusal(http.MethodGet, nil); got != "" {
		t.Errorf("Refusal(nil) = %q", got)
	}
}

func TestRefusalNeedsNoAllocationForACanonicalPath(t *testing.T) {
	u := &url.URL{Path: "/api/v1/users/7"}
	if n := testing.AllocsPerRun(100, func() { _ = Refusal(http.MethodGet, u) }); n != 0 {
		t.Errorf("Refusal allocates %v times", n)
	}
}

// A path that is not refused holds no dot segment, however often a server up to
// the bound of the settling decodes it.
func FuzzRefusal(f *testing.F) {
	for _, seed := range []string{"/", "/a/../b", "/a/%2e%2e/b", "/a/%252e./b", `/a\..`, "/..;/a", "/%25%32%65/", "/a%00", "*"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, target string) {
		u, err := url.ParseRequestURI(target)
		if err != nil || Refusal(http.MethodGet, u) != "" {
			return
		}
		read := u.EscapedPath()
		for round := 0; round < maxSettleRounds+2; round++ {
			read = unescape(read)
			for _, segment := range strings.FieldsFunc(read, func(r rune) bool { return r == '/' || r == '\\' }) {
				segment, _, _ = strings.Cut(segment, ";")
				if segment == "." || segment == ".." {
					t.Fatalf("Refusal(%q) lets a dot segment pass in decoding %d: %q", target, round+1, read)
				}
			}
		}
	})
}
