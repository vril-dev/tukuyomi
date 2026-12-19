// Package requestpath reads a request path in more than one way, so that a policy that
// restricts and a policy that exempts can each take the safe one.
//
// The literal reading is the path that net/http builds from the request
// target: every percent-escape decoded once, nothing else changed. The
// canonical reading goes further and gives the path one spelling: separators
// written as "%2F" or "\" are separators, ";parameters" are dropped, empty
// segments are merged and "." and ".." segments are resolved (RFC 3986
// section 5.2.4 and 6.2.2). A server may read the same request target as
// either, so a rule that restricts applies when any reading matches and a rule
// that exempts holds only when every reading matches.
package requestpath

import (
	"net/url"
	"strings"
)

// Paths holds the readings of one request path. Settled differs from
// Canonical only when an escape was written twice ("%252e"): it is the
// canonical reading of the path with those escapes decoded as well, which is
// what an application that decodes the path again reads.
type Paths struct {
	Literal   string
	Canonical string
	Settled   string
}

// maxSettleRounds bounds the extra decoding rounds, so that a path made of
// nested escapes costs a few passes and no more.
const maxSettleRounds = 3

// FromURL returns the readings of the path of u. An empty path is the root
// path (RFC 3986 section 6.2.3).
func FromURL(u *url.URL) Paths {
	if u == nil {
		return Paths{}
	}
	literal := u.Path
	if literal == "" {
		literal = "/"
	}
	escaped := u.EscapedPath()
	canonical := Canonical(escaped)
	settled := canonical
	if strings.Contains(canonical, "%") {
		again := unescape(escaped)
		for i := 0; i < maxSettleRounds; i++ {
			next := unescape(again)
			if next == again {
				break
			}
			again = next
		}
		settled = Canonical(again)
	}
	return Paths{Literal: literal, Canonical: canonical, Settled: settled}
}

// Each yields the readings that differ, the literal one first.
func (p Paths) Each(yield func(string) bool) {
	if !yield(p.Literal) {
		return
	}
	if p.Canonical != p.Literal && !yield(p.Canonical) {
		return
	}
	if p.Settled != p.Canonical && p.Settled != p.Literal {
		yield(p.Settled)
	}
}

// Any reports whether match accepts at least one reading.
func (p Paths) Any(match func(string) bool) bool {
	for path := range p.Each {
		if match(path) {
			return true
		}
	}
	return false
}

// All reports whether match accepts every reading.
func (p Paths) All(match func(string) bool) bool {
	for path := range p.Each {
		if !match(path) {
			return false
		}
	}
	return true
}

// Canonical returns the canonical reading of an escaped request path: escapes
// decoded once (a malformed escape stays as written), "\" read as "/",
// ";parameters" removed from every segment, empty segments merged, "." and ".."
// resolved and ".." above the root dropped. A trailing slash stays; a path that
// ends in "." or ".." names a directory and gets one. A path that does not start
// with "/" (the asterisk-form target) is returned as it is.
func Canonical(escaped string) string {
	if escaped == "" {
		return "/"
	}
	if escaped[0] != '/' {
		return escaped
	}
	if canonicalAsWritten(escaped) {
		return escaped
	}

	decoded := unescape(escaped)
	var out []string
	dir := false
	for segment := range strings.SplitSeq(strings.ReplaceAll(decoded, `\`, "/"), "/") {
		if i := strings.IndexByte(segment, ';'); i >= 0 {
			segment = segment[:i]
		}
		switch segment {
		case "":
			dir = true
		case ".":
			dir = true
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			dir = true
		default:
			out = append(out, segment)
			dir = false
		}
	}
	if len(out) == 0 {
		return "/"
	}
	canonical := "/" + strings.Join(out, "/")
	if dir {
		canonical += "/"
	}
	return canonical
}

// canonicalAsWritten reports whether p (which starts with "/") is already
// canonical, which is the usual case and needs no allocation.
func canonicalAsWritten(p string) bool {
	if strings.ContainsAny(p, `%\;`) || strings.Contains(p, "//") {
		return false
	}
	rest := p[1:]
	for {
		i := strings.IndexByte(rest, '/')
		segment := rest
		if i >= 0 {
			segment = rest[:i]
		}
		if segment == "." || segment == ".." {
			return false
		}
		if i < 0 {
			return true
		}
		rest = rest[i+1:]
	}
}

// unescape decodes every valid "%XX" once. A "%" that is not followed by two
// hex digits stays as written.
func unescape(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if h, ok := unhex(s[i+1]); ok {
				if l, ok := unhex(s[i+2]); ok {
					b.WriteByte(h<<4 | l)
					i += 2
					continue
				}
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
