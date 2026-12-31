package wafexclusion

import (
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"strconv"
	"strings"
)

const (
	ruleMessage = "tukuyomi fp_tuner scoped exclusion"

	subtreeSuffix = "(?:/|$)"
)

var (
	hostLineParts = regexp.MustCompile(`^SecRule REQUEST_HEADERS:Host "@(streq|rx) ([^"\r\n]+)" "id:([0-9]{6,}),phase:1,pass,nolog,(?:t:lowercase,)?chain,msg:'([^'\r\n]*)'"$`)
	pathLineParts = regexp.MustCompile(`^SecRule (REQUEST_URI "@beginsWith|REQUEST_FILENAME "@streq|REQUEST_FILENAME "@rx) ([^"\r\n]+)" "([^"\r\n]+)"$`)
	targetParts   = regexp.MustCompile(`^ctl:ruleRemoveTargetById=([0-9]{1,9});([A-Za-z0-9_.:!\[\]-]+)$`)

	errRuleForm = errors.New("must be a scoped exclusion: a chain of the Host header and the path")
)

// RuleText returns the exclusion as an operator reads and approves it. It leaves out
// the expiry. Its ID comes from the content and lies in the range of v1.9.0, so the text
// can be added to a rule file.
func (e Exclusion) RuleText() string {
	return e.ruleLines(e.textID(), false)
}

// Directives returns the exclusion as the WAF loads it.
func (e Exclusion) Directives() string {
	return e.ruleLines(e.ID, true) + "\n"
}

func (e Exclusion) ruleLines(id int, withExpiry bool) string {
	operator, operand := e.hostCondition()
	last := targetActions(e.Targets)
	if withExpiry && !e.ExpiresAt.IsZero() {
		// Behind the path, so that only requests to the path take the time for it.
		last = fmt.Sprintf("chain\"\nSecRule TIME_EPOCH \"@lt %d\" \"%s", e.ExpiresAt.Unix(), last)
	}
	return fmt.Sprintf(
		"SecRule REQUEST_HEADERS:Host \"@%s %s\" \"id:%d,phase:1,pass,nolog,t:lowercase,chain,msg:'%s'\"\nSecRule %s\" \"%s\"",
		operator, operand, id, ruleMessage, e.pathCondition(), last,
	)
}

func (e Exclusion) hostCondition() (operator, operand string) {
	if e.Scheme == "" {
		return "streq", e.Host
	}
	return "rx", "^" + regexp.QuoteMeta(e.Host) + "(:" + defaultPort(e.Scheme) + ")?$"
}

func (e Exclusion) pathCondition() string {
	switch e.PathMatch {
	case PathPrefix:
		return `REQUEST_URI "@beginsWith ` + e.Path
	case PathSubtree:
		return `REQUEST_FILENAME "@rx ` + subtreeOperand(e.Path)
	default:
		return `REQUEST_FILENAME "@streq ` + e.Path
	}
}

func subtreeOperand(path string) string {
	if strings.HasSuffix(path, "/") {
		return "^" + regexp.QuoteMeta(path)
	}
	return "^" + regexp.QuoteMeta(path) + subtreeSuffix
}

func (e Exclusion) textID() int {
	operator, operand := e.hostCondition()
	h := fnv.New32a()
	scope := e.Path
	if e.PathMatch != PathPrefix {
		scope = e.PathMatch + ":" + e.Path
	}
	// The first target stands apart to give an old exclusion the ID that v1.9.0 gives it.
	first, more := e.Targets[0], targetActions(e.Targets[1:])
	if more != "" {
		more = "," + more
	}
	_, _ = h.Write([]byte(strconv.Itoa(first.RuleID)))
	_, _ = h.Write([]byte("|" + operator + "|" + operand + "|" + scope + "|" + first.Variable + more))
	// Few enough digits for Coraza, and enough numbers that two exclusions hardly meet.
	return 190000000 + int(h.Sum32()%9000000)
}

// ParseRuleText reads a text that RuleText, v1.9.0 or an earlier version wrote. The
// result has no ID, because the one of the text stands for its content only.
func ParseRuleText(text string) (Exclusion, error) {
	e, _, err := parseRuleText(text)
	return e, err
}

func parseRuleText(text string) (e Exclusion, message string, err error) {
	hostLine, pathLine, ok := strings.Cut(strings.TrimSpace(text), "\n")
	if !ok {
		return Exclusion{}, "", errRuleForm
	}
	hostParts := hostLineParts.FindStringSubmatch(strings.TrimSpace(hostLine))
	pathParts := pathLineParts.FindStringSubmatch(strings.TrimSpace(pathLine))
	if hostParts == nil || pathParts == nil {
		return Exclusion{}, "", errRuleForm
	}
	e = Exclusion{Origin: OriginLocal}
	if e.Host, e.Scheme, err = parseHostCondition(hostParts[1], hostParts[2]); err != nil {
		return Exclusion{}, "", err
	}
	switch pathParts[1] {
	case `REQUEST_URI "@beginsWith`:
		e.PathMatch, e.Path, e.LoadedLast = PathPrefix, strings.TrimSpace(pathParts[2]), true
	case `REQUEST_FILENAME "@streq`:
		e.PathMatch, e.Path = PathExact, strings.TrimSpace(pathParts[2])
	default:
		e.PathMatch = PathSubtree
		if e.Path, err = parseSubtreeOperand(pathParts[2]); err != nil {
			return Exclusion{}, "", err
		}
	}
	for _, action := range strings.Split(pathParts[3], ",") {
		match := targetParts.FindStringSubmatch(action)
		if match == nil {
			return Exclusion{}, "", errRuleForm
		}
		ruleID, err := strconv.Atoi(match[1])
		if err != nil {
			return Exclusion{}, "", errRuleForm
		}
		e.Targets = append(e.Targets, Target{RuleID: ruleID, Variable: match[2]})
	}
	if err := e.Validate(); err != nil {
		return Exclusion{}, "", err
	}
	return e, hostParts[4], nil
}

func parseHostCondition(operator, operand string) (host, scheme string, err error) {
	if operator == "streq" {
		if host := NormalizeHost(operand); host != "" {
			return host, "", nil
		}
		return "", "", errRuleForm
	}
	for _, scheme := range []string{"http", "https"} {
		quoted, ok := strings.CutSuffix(operand, "(:"+defaultPort(scheme)+")?$")
		if !ok {
			continue
		}
		quoted, ok = strings.CutPrefix(quoted, "^")
		if !ok {
			break
		}
		host, err := unquoteRegexp(quoted)
		if err != nil {
			return "", "", err
		}
		return host, scheme, nil
	}
	return "", "", errRuleForm
}

func parseSubtreeOperand(operand string) (string, error) {
	quoted, ok := strings.CutPrefix(operand, "^")
	if !ok {
		return "", errRuleForm
	}
	quoted, withSuffix := strings.CutSuffix(quoted, subtreeSuffix)
	path, err := unquoteRegexp(quoted)
	if err != nil {
		return "", err
	}
	if withSuffix == strings.HasSuffix(path, "/") {
		return "", errRuleForm
	}
	return path, nil
}

// unquoteRegexp is the inverse of regexp.QuoteMeta and refuses everything else.
func unquoteRegexp(quoted string) (string, error) {
	var out strings.Builder
	for i := 0; i < len(quoted); i++ {
		if quoted[i] == '\\' {
			i++
			if i == len(quoted) {
				return "", errRuleForm
			}
		}
		out.WriteByte(quoted[i])
	}
	if literal := out.String(); literal != "" && regexp.QuoteMeta(literal) == quoted {
		return literal, nil
	}
	return "", errRuleForm
}
