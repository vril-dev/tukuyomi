package requestpath

import (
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
