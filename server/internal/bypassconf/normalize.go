package bypassconf

import (
	"net/url"
	"path"
	"strings"
)

// normalize gives an entry path one spelling. It is not applied to a request
// path, which net/http has decoded once already.
func normalize(p string) string {
	if p == "" {
		return "/"
	}

	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}

	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}

	clean := path.Clean(p)
	if strings.HasSuffix(p, "/") && clean != "/" {
		clean += "/"
	}

	return clean
}

func mergeSlashes(p string) string {
	if !strings.Contains(p, "//") {
		return p
	}
	merged := make([]byte, 0, len(p))
	for i := range len(p) {
		if p[i] != '/' || i == 0 || p[i-1] != '/' {
			merged = append(merged, p[i])
		}
	}
	return string(merged)
}

func eqLoosely(a, b string) bool {
	strip := func(s string) string {
		if s == "/" {
			return s
		}

		return strings.TrimSuffix(s, "/")
	}

	return strip(a) == strip(b)
}
