package wafexclusion

import (
	"fmt"
	"strings"
	"time"
)

const (
	fileCommentPrefix = "# fp-tuner proposal="
	fileHostPrefix    = "SecRule REQUEST_HEADERS:Host "
)

// FileResult is what FromRuleFile found in a rule file.
type FileResult struct {
	Exclusions []Exclusion
	// Rest is the file without them. It is the file itself when there are none.
	Rest []byte
	// Warnings name the exclusions that the list cannot hold. They stay in the file.
	Warnings []FileWarning
}

type FileWarning struct {
	Line   int
	Reason string
}

func (w FileWarning) String() string {
	return fmt.Sprintf("line %d: %s", w.Line, w.Reason)
}

// FromRuleFile takes the exclusions that v1.9.0 and earlier versions appended to a rule
// file out of it. It knows them by the comment above or by their message, so a rule that
// an operator wrote stays.
func FromRuleFile(raw []byte) FileResult {
	lines := strings.Split(string(raw), "\n")
	keep := make([]string, 0, len(lines))
	result := FileResult{Rest: raw}
	for i := 0; i < len(lines); i++ {
		comment, hasComment := strings.CutPrefix(strings.TrimSpace(lines[i]), fileCommentPrefix)
		at := i
		if hasComment {
			at++
		}
		if at >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[at]), fileHostPrefix) || continued(lines, at) {
			if hasComment && at < len(lines) && isDirective(lines[at]) {
				result.Warnings = append(result.Warnings, FileWarning{Line: at + 1, Reason: errRuleForm.Error()})
			}
			keep = append(keep, lines[i])
			continue
		}
		second := ""
		if at+1 < len(lines) {
			second = lines[at+1]
		}
		e, message, err := parseRuleText(lines[at] + "\n" + second)
		if !hasComment && message != ruleMessage && !strings.Contains(lines[at], ruleMessage) {
			keep = append(keep, lines[i])
			continue
		}
		if err != nil {
			result.Warnings = append(result.Warnings, FileWarning{Line: at + 1, Reason: err.Error()})
			keep = append(keep, lines[i:at+1]...)
			i = at
			continue
		}
		e.LoadedLast = true
		e.ProposalID, e.CreatedAt = parseFileComment(comment)
		result.Exclusions = append(result.Exclusions, e)
		// The blank line in front was written with the exclusion.
		if n := len(keep); n > 0 && strings.TrimSpace(keep[n-1]) == "" {
			keep = keep[:n-1]
		}
		i = at + 1
	}
	if len(result.Exclusions) > 0 {
		result.Rest = []byte(strings.Join(keep, "\n"))
	}
	return result
}

// continued reports whether the line belongs to a directive that began above it.
func continued(lines []string, i int) bool {
	return i > 0 && strings.HasSuffix(strings.TrimSpace(lines[i-1]), `\`)
}

func isDirective(line string) bool {
	line = strings.TrimSpace(line)
	return line != "" && !strings.HasPrefix(line, "#")
}

// parseFileComment reads "ID applied_at=TIME". Both are for the reader only.
func parseFileComment(comment string) (string, time.Time) {
	id, stamp, _ := strings.Cut(comment, " applied_at=")
	id = strings.TrimSpace(id)
	if !ProposalIDAllowed(id) {
		id = ""
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(stamp))
	if err != nil {
		return id, time.Time{}
	}
	return id, at.UTC()
}
