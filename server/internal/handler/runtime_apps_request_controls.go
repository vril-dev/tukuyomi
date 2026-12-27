package handler

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/crypto/bcrypt"

	"tukuyomi/internal/requestpath"
)

const maxVhostRewritePasses = 8

type vhostRequestControlResult struct {
	RequestPath string
	Query       string
	Response    *http.Response
}

func applyVhostRequestControls(r *http.Request, vhost VhostConfig, paths requestpath.Paths, rawQuery string) (vhostRequestControlResult, error) {
	requestPath := normalizeVhostRequestPath(paths.Literal)
	rawQuery = strings.TrimPrefix(strings.TrimSpace(rawQuery), "?")

	if resp, handled, err := evaluateVhostAccessControl(r, vhost, paths); err != nil {
		return vhostRequestControlResult{}, err
	} else if handled {
		if resp != nil {
			return vhostRequestControlResult{Response: resp}, nil
		}
		return vhostRequestControlResult{
			RequestPath: requestPath,
			Query:       rawQuery,
		}, nil
	}

	nextPath, nextQuery, resp, err := applyVhostRewriteRules(requestPath, rawQuery, vhost.RewriteRules)
	if err != nil {
		return vhostRequestControlResult{}, err
	}
	if resp != nil {
		return vhostRequestControlResult{Response: resp}, nil
	}
	return vhostRequestControlResult{
		RequestPath: nextPath,
		Query:       nextQuery,
	}, nil
}

// evaluateVhostAccessControl applies the access rules to every reading of the
// path, and one refusal refuses the request. The returned bool reports whether a
// rule decided for the path as received.
func evaluateVhostAccessControl(r *http.Request, vhost VhostConfig, paths requestpath.Paths) (*http.Response, bool, error) {
	clientIP, ok := vhostRemoteAddr(r)
	var decided []int
	for path := range paths.Each {
		index := vhostAccessRuleForPath(vhost.AccessRules, path, clientIP, ok)
		if slices.Contains(decided, index) {
			continue
		}
		decided = append(decided, index)
		resp, err := enforceVhostAccessRule(r, vhost, index, clientIP, ok)
		if resp != nil || err != nil {
			return resp, true, err
		}
	}
	return nil, decided[0] >= 0, nil
}

// vhostAccessRuleForPath returns the index of the access rule that decides for
// path, or -1 when none does.
func vhostAccessRuleForPath(rules []VhostAccessRule, path string, clientIP netip.Addr, ok bool) int {
	for i, rule := range rules {
		if !vhostAccessRuleMatchesPath(rule.PathPattern, path) {
			continue
		}
		if rule.Action == "allow" {
			return i
		}
		if rule.Action == "deny" && (len(rule.CIDRs) == 0 || (ok && vhostCIDRMatch(rule.CIDRs, clientIP))) {
			return i
		}
	}
	return -1
}

// enforceVhostAccessRule returns the response that refuses the request, or nil.
// Without a rule (-1), the basic auth of the Runtime App applies.
func enforceVhostAccessRule(r *http.Request, vhost VhostConfig, index int, clientIP netip.Addr, ok bool) (*http.Response, error) {
	if index < 0 {
		return enforceVhostBasicAuth(r, vhost.BasicAuth)
	}
	rule := vhost.AccessRules[index]
	if rule.Action == "deny" || (len(rule.CIDRs) > 0 && (!ok || !vhostCIDRMatch(rule.CIDRs, clientIP))) {
		return buildDirectStatusResponse(r, http.StatusForbidden), nil
	}
	return enforceVhostBasicAuth(r, rule.BasicAuth)
}

func applyVhostRewriteRules(requestPath string, rawQuery string, rules []VhostRewriteRule) (string, string, *http.Response, error) {
	requestPath = normalizeVhostRequestPath(requestPath)
	rawQuery = strings.TrimPrefix(strings.TrimSpace(rawQuery), "?")
	if len(rules) == 0 {
		return requestPath, rawQuery, nil, nil
	}
	currentPath := requestPath
	currentQuery := rawQuery
	for pass := 0; pass < maxVhostRewritePasses; pass++ {
		restart := false
		matched := false
		for _, rule := range rules {
			re, err := vhostRewriteCompiledRegexp(rule)
			if err != nil {
				return "", "", nil, err
			}
			if !re.MatchString(currentPath) {
				continue
			}
			matched = true
			rewritten := re.ReplaceAllString(currentPath, rule.Replacement)
			nextPath, nextQuery := splitVhostRewriteResult(rewritten, currentQuery, rule.PreserveQuery)
			switch rule.Flag {
			case "redirect":
				return "", "", buildVhostRedirectResponse(nextPath, nextQuery, http.StatusFound), nil
			case "permanent":
				return "", "", buildVhostRedirectResponse(nextPath, nextQuery, http.StatusMovedPermanently), nil
			case "last":
				currentPath = nextPath
				currentQuery = nextQuery
				restart = true
			default:
				return nextPath, nextQuery, nil, nil
			}
			break
		}
		if !matched {
			return currentPath, currentQuery, nil, nil
		}
		if !restart {
			return currentPath, currentQuery, nil, nil
		}
	}
	return "", "", nil, fmt.Errorf("rewrite limit exceeded for %q", requestPath)
}

// vhostRewriteCompiledRegexp returns the pattern that validation compiled. A
// rule that was not validated is compiled here; the result is not stored,
// because requests share the rules.
func vhostRewriteCompiledRegexp(rule VhostRewriteRule) (*regexp.Regexp, error) {
	if rule.compiled != nil {
		return rule.compiled, nil
	}
	return regexp.Compile(rule.Pattern)
}

func splitVhostRewriteResult(rewritten string, originalQuery string, preserveQuery bool) (string, string) {
	pathPart := rewritten
	replacementQuery := ""
	if idx := strings.Index(pathPart, "?"); idx >= 0 {
		replacementQuery = strings.TrimSpace(pathPart[idx+1:])
		pathPart = pathPart[:idx]
	}
	nextPath := normalizeVhostRequestPath(pathPart)
	switch {
	case replacementQuery != "" && preserveQuery:
		return nextPath, mergeVhostQueryStrings(replacementQuery, originalQuery)
	case replacementQuery != "":
		return nextPath, replacementQuery
	case preserveQuery:
		return nextPath, originalQuery
	default:
		return nextPath, ""
	}
}

func mergeVhostQueryStrings(parts ...string) string {
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		next := strings.TrimPrefix(strings.TrimSpace(part), "?")
		if next == "" {
			continue
		}
		out = append(out, next)
	}
	return strings.Join(out, "&")
}

func vhostAccessRuleMatchesPath(pattern string, requestPath string) bool {
	pattern = normalizeVhostRequestPath(pattern)
	requestPath = normalizeVhostRequestPath(requestPath)
	if pattern == "/" {
		return true
	}
	return requestPath == pattern || strings.HasPrefix(requestPath, pattern+"/")
}

func vhostCIDRMatch(cidrs []string, addr netip.Addr) bool {
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func vhostRemoteAddr(r *http.Request) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if host == "" {
		return netip.Addr{}, false
	}
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

func enforceVhostBasicAuth(r *http.Request, auth *VhostBasicAuth) (*http.Response, error) {
	if auth == nil {
		return nil, nil
	}
	username, password, ok := r.BasicAuth()
	if !ok {
		return buildVhostUnauthorizedResponse(r, auth.Realm), nil
	}
	for _, user := range auth.Users {
		if user.Username != username {
			continue
		}
		if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
			return buildVhostUnauthorizedResponse(r, auth.Realm), nil
		}
		return nil, nil
	}
	// An unknown name takes the same check, against the configured hash that
	// costs the most, and the result is not used. The answer time then does
	// not show which names exist, as long as the hashes have the same cost.
	if hash := vhostBasicAuthCostliestHash(auth.Users); hash != "" {
		_ = bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
	}
	return buildVhostUnauthorizedResponse(r, auth.Realm), nil
}

// vhostBasicAuthCostliestHash returns the password hash of the highest bcrypt
// cost. Reading the cost does not run the hash.
func vhostBasicAuthCostliestHash(users []VhostBasicAuthUser) string {
	hash, highest := "", -1
	for _, user := range users {
		cost, err := bcrypt.Cost([]byte(user.PasswordHash))
		if err != nil {
			continue
		}
		if cost > highest {
			hash, highest = user.PasswordHash, cost
		}
	}
	return hash
}

func buildVhostUnauthorizedResponse(r *http.Request, realm string) *http.Response {
	escapedRealm := strings.ReplaceAll(strings.TrimSpace(realm), `"`, `\"`)
	if escapedRealm == "" {
		escapedRealm = "Restricted"
	}
	resp := buildDirectStatusResponse(r, http.StatusUnauthorized)
	if resp.Header == nil {
		resp.Header = make(http.Header)
	}
	resp.Header.Set("WWW-Authenticate", fmt.Sprintf(`Basic realm="%s"`, escapedRealm))
	body := []byte("Unauthorized\n")
	resp.Body = ioNopCloserBytes(body, r)
	resp.ContentLength = int64(len(body))
	return resp
}

// vhostRedirectLocationPath keeps a rewrite redirect on this host. The path
// carries client input, and path.Clean already folds "//", but browsers also
// read '\' as '/' and drop tabs and newlines from URLs: "/\evil.example" or
// "/<TAB>/evil.example" would leave the site. Those bytes are percent-encoded,
// which is how the client must have sent them; every other byte is kept.
func vhostRedirectLocationPath(p string) string {
	var b strings.Builder
	b.Grow(len(p))
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '\\' || c < 0x20 || c == 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
			continue
		}
		b.WriteByte(c)
	}
	out := b.String()
	if strings.HasPrefix(out, "//") {
		out = "/" + strings.TrimLeft(out, "/")
	}
	return out
}

func buildVhostRedirectResponse(path string, rawQuery string, statusCode int) *http.Response {
	body := []byte(http.StatusText(statusCode) + "\n")
	location := requestURI(vhostRedirectLocationPath(path), rawQuery)
	return &http.Response{
		StatusCode:    statusCode,
		Status:        fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Location": []string{location}, "Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:          ioNopCloserBytes(body, nil),
		ContentLength: int64(len(body)),
	}
}

func ioNopCloserBytes(body []byte, r *http.Request) io.ReadCloser {
	if r != nil && r.Method == http.MethodHead {
		return io.NopCloser(bytes.NewReader(nil))
	}
	return io.NopCloser(bytes.NewReader(body))
}
