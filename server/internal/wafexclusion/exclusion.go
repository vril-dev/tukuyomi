// Package wafexclusion holds the exclusions that FP Tuner applied: one takes one
// variable off one or more WAF rules, for one host and one path. The package checks
// them, writes them as WAF rules and reads them back. It has no access to the DB.
package wafexclusion

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tukuyomi/internal/waf"
	"tukuyomi/internal/wafmatch"
)

const (
	// OriginLocal is an exclusion that was applied on this Gateway, OriginCenter one
	// that Center manages.
	OriginLocal  = "local"
	OriginCenter = "center"

	// PathExact covers the path alone, PathSubtree the path and everything below it.
	PathExact   = "exact"
	PathSubtree = "subtree"
	// PathPrefix covers every path that begins with the text, so /search also covers
	// /search-internal. Only exclusions of v1.9.0 and earlier have it.
	PathPrefix = "prefix"

	// MaxTargets limits the rules of one exclusion.
	MaxTargets = 5

	maxPathBytes  = 2048
	maxNameBytes  = 255
	maxRuleID     = 999999999
	maxExpiryTime = 10 * 366 * 24 * time.Hour

	// MaxReasonBytes limits the reason that is kept with an exclusion.
	MaxReasonBytes = 512
)

var (
	variableAllowed   = regexp.MustCompile(`^[A-Za-z0-9_.:!\[\]-]+$`)
	proposalIDAllowed = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)
)

// Target is a rule that stops inspecting a variable.
type Target struct {
	RuleID   int    `json:"rule_id"`
	Variable string `json:"matched_variable"`
}

type Exclusion struct {
	// ID is the ID of the rule in the WAF. It is never used for another exclusion.
	ID     int    `json:"id,omitempty"`
	Origin string `json:"origin"`
	// CenterID is the ID that Center gave to an exclusion of OriginCenter.
	CenterID int `json:"center_id,omitempty"`

	Host string `json:"host"`
	// Scheme is set when Host stands for itself with and without the default port of the
	// scheme. Otherwise the Host header has to be the same as Host.
	Scheme    string   `json:"scheme,omitempty"`
	Path      string   `json:"path"`
	PathMatch string   `json:"path_match"`
	Targets   []Target `json:"targets"`
	// LoadedLast is set for an exclusion of a rule file, where it stood behind the other
	// rules. It stays there, also with a narrower scope: it does not reach the rules of
	// phase 1, and only an approved exclusion may start to.
	LoadedLast bool `json:"loaded_last,omitempty"`
	// ExpiresAt is zero for an exclusion that does not expire.
	ExpiresAt time.Time `json:"expires_at,omitzero"`

	CreatedAt  time.Time `json:"created_at,omitzero"`
	CreatedBy  string    `json:"created_by,omitempty"`
	ProposalID string    `json:"proposal_id,omitempty"`
	Provider   string    `json:"provider,omitempty"`
	Model      string    `json:"model,omitempty"`
	Reason     string    `json:"reason,omitempty"`
}

// Validate checks everything that goes into a rule. Host, path and variable have to be
// in the form that the Normalize functions return.
func (e Exclusion) Validate() error {
	if e.Host == "" || NormalizeHost(e.Host) != e.Host || NormalizeScheme(e.Scheme) != e.Scheme {
		return errors.New("host is not valid")
	}
	if hostOnly, port := splitHostPort(e.Host); e.Scheme != "" && (hostOnly != e.Host || port != "") {
		return errors.New("host with a scheme must have no port")
	}
	if NormalizePath(e.Path) == "" || NormalizePath(e.Path) != e.Path {
		return errors.New("path is not valid")
	}
	switch e.PathMatch {
	case PathExact, PathSubtree, PathPrefix:
	default:
		return fmt.Errorf("path_match must be %s, %s or %s", PathExact, PathSubtree, PathPrefix)
	}
	if e.PathMatch == PathPrefix && !e.LoadedLast {
		return fmt.Errorf("path_match %s needs loaded_last", PathPrefix)
	}
	if err := validateTargets(e.Targets); err != nil {
		return err
	}
	if !e.ExpiresAt.IsZero() && e.ExpiresAt.Unix() <= 0 {
		return errors.New("expires_at is not valid")
	}
	switch e.Origin {
	case OriginLocal:
		if e.CenterID != 0 {
			return errors.New("center_id is only for an exclusion of Center")
		}
	case OriginCenter:
		if e.CenterID <= 0 {
			return errors.New("center_id is missing")
		}
		if e.LoadedLast {
			return errors.New("loaded_last is only for an exclusion of a rule file")
		}
	default:
		return fmt.Errorf("origin must be %s or %s", OriginLocal, OriginCenter)
	}
	if e.ProposalID != "" && !ProposalIDAllowed(e.ProposalID) {
		return errors.New("proposal_id is not valid")
	}
	for _, text := range []string{e.CreatedBy, e.Provider, e.Model} {
		if len(text) > maxNameBytes || !utf8.ValidString(text) {
			return errors.New("created_by, provider or model is not valid")
		}
	}
	if len(e.Reason) > MaxReasonBytes || !utf8.ValidString(e.Reason) {
		return fmt.Errorf("reason must be UTF-8 text of at most %d bytes", MaxReasonBytes)
	}
	return nil
}

func validateTargets(targets []Target) error {
	if len(targets) == 0 {
		return errors.New("a target rule is required")
	}
	if len(targets) > MaxTargets {
		return fmt.Errorf("must not target more than %d rules", MaxTargets)
	}
	for i, target := range targets {
		switch {
		case target.RuleID <= 0 || target.RuleID > maxRuleID:
			return errors.New("the ID of a target rule is not valid")
		case wafmatch.IsAnomalyEvaluationRule(target.RuleID):
			return fmt.Errorf("must not target rule %d, which only evaluates the anomaly score", target.RuleID)
		case waf.IsRequestBodyPolicyRule(target.RuleID):
			return fmt.Errorf("must not target rule %d, which stands for a limit of the request body inspection", target.RuleID)
		case NormalizeVariable(target.Variable) != target.Variable || target.Variable == "":
			return fmt.Errorf("must not target the variable or whole collection %q", target.Variable)
		case slices.Contains(targets[:i], target):
			return fmt.Errorf("targets rule %d twice", target.RuleID)
		}
	}
	return nil
}

// CheckExpiry checks the time that an operator chose. Zero means no expiry.
func CheckExpiry(expiresAt, now time.Time) error {
	if expiresAt.IsZero() {
		return nil
	}
	if !expiresAt.After(now) {
		return errors.New("expires_at must be in the future")
	}
	if expiresAt.After(now.Add(maxExpiryTime)) {
		return errors.New("expires_at must be at most 10 years ahead")
	}
	return nil
}

// Expired reports whether the exclusion has no effect any more. The WAF compares whole
// seconds.
func (e Exclusion) Expired(now time.Time) bool {
	return !e.ExpiresAt.IsZero() && now.Unix() >= e.ExpiresAt.Unix()
}

// SameEffect reports whether both exclusions take the same variables off the same rules
// for the same requests. The expiry and LoadedLast do not count.
func (e Exclusion) SameEffect(other Exclusion) bool {
	return e.Host == other.Host && e.Scheme == other.Scheme && e.Path == other.Path && e.PathMatch == other.PathMatch &&
		slices.Equal(sortedTargets(e.Targets), sortedTargets(other.Targets))
}

func sortedTargets(targets []Target) []Target {
	sorted := slices.Clone(targets)
	slices.SortFunc(sorted, func(a, b Target) int {
		if a.RuleID != b.RuleID {
			return a.RuleID - b.RuleID
		}
		return strings.Compare(a.Variable, b.Variable)
	})
	return sorted
}

// NarrowerPathMatch reports whether next covers fewer paths than current.
func NarrowerPathMatch(current, next string) bool {
	width := map[string]int{PathExact: 1, PathSubtree: 2, PathPrefix: 3}
	return width[next] > 0 && width[next] < width[current]
}

// ProposalIDAllowed reports whether the text can stand as the ID of a proposal.
func ProposalIDAllowed(id string) bool {
	return proposalIDAllowed.MatchString(id)
}

// NormalizePath returns the path as it can stand in a rule, or "" for one that cannot.
func NormalizePath(v string) string {
	p := strings.TrimSpace(v)
	if p == "" || !strings.HasPrefix(p, "/") {
		return ""
	}
	// Coraza expands %{...} in the operand: "/%{tx.x}" would match every path. It reads
	// a backslash as an escape. Text that is not UTF-8 is changed in the log, so a rule
	// for it matches nothing.
	if len(p) > maxPathBytes || strings.ContainsAny(p, "\n\r\"\\\uFFFD") || strings.Contains(p, "%{") || !utf8.ValidString(p) {
		return ""
	}
	return p
}

// NormalizeHost returns the host in lower case, with its port, or "" for text that is no
// host.
func NormalizeHost(v string) string {
	s := strings.TrimSpace(strings.ToLower(v))
	if s == "" || len(s) > maxNameBytes {
		return ""
	}
	// The parser below lets a quote pass and decodes "%", which the Host header would not
	// match. The WAF does not load a rule with a quote in the host.
	if strings.ContainsAny(s, "/ \t\r\n\"\\%") {
		return ""
	}
	parsed, err := url.Parse("http://" + s)
	if err != nil || parsed.Host == "" {
		return ""
	}
	return strings.ToLower(parsed.Host)
}

// NormalizeScheme returns http, https or "".
func NormalizeScheme(v string) string {
	switch s := strings.ToLower(strings.TrimSpace(v)); s {
	case "http", "https":
		return s
	default:
		return ""
	}
}

// InferScheme returns the scheme of a host with a default port, or "".
func InferScheme(host string) string {
	switch _, port := splitHostPort(host); port {
	case "80":
		return "http"
	case "443":
		return "https"
	default:
		return ""
	}
}

func splitHostPort(host string) (string, string) {
	normalized := NormalizeHost(host)
	if normalized == "" {
		return "", ""
	}
	parsed, err := url.Parse("http://" + normalized)
	if err != nil || parsed.Host == "" {
		return normalized, ""
	}
	port := parsed.Port()
	if port == "" {
		return strings.ToLower(parsed.Host), ""
	}
	return strings.ToLower(strings.TrimSuffix(parsed.Host, ":"+port)), port
}

// NormalizeHostScope returns the host and scheme of an exclusion for a request to host.
// The scheme is empty when the Host header has to be the same as the returned host.
func NormalizeHostScope(host, scheme string) (string, string) {
	normalizedHost := NormalizeHost(host)
	normalizedScheme := NormalizeScheme(scheme)
	if normalizedScheme == "" {
		normalizedScheme = InferScheme(normalizedHost)
	}
	hostOnly, port := splitHostPort(normalizedHost)
	if hostOnly != "" && normalizedScheme != "" && (port == "" || port == defaultPort(normalizedScheme)) {
		return hostOnly, normalizedScheme
	}
	return normalizedHost, ""
}

func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// NormalizeVariable returns the variable as it can stand in a rule, or "" for one that
// cannot or that does not name one value.
func NormalizeVariable(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	if len(s) > maxNameBytes || !variableAllowed.MatchString(s) || !oneValue(s) {
		return ""
	}
	return s
}

// oneValue reports whether the variable names one value. The name of a collection
// without a key, as an argument with an empty name leaves it, would take all of its
// values off the rule.
func oneValue(variable string) bool {
	name, key, _ := strings.Cut(variable, ":")
	if key != "" {
		return true
	}
	switch name {
	case "REQUEST_URI", "REQUEST_URI_RAW", "REQUEST_FILENAME", "REQUEST_BASENAME", "REQUEST_LINE",
		"REQUEST_METHOD", "REQUEST_PROTOCOL", "REQUEST_BODY", "QUERY_STRING":
		return name == variable
	default:
		return false
	}
}

func targetActions(targets []Target) string {
	actions := make([]string, len(targets))
	for i, target := range targets {
		actions[i] = "ctl:ruleRemoveTargetById=" + strconv.Itoa(target.RuleID) + ";" + target.Variable
	}
	return strings.Join(actions, ",")
}
