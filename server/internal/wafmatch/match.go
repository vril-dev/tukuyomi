package wafmatch

import (
	"strings"
	"unicode/utf8"

	"tukuyomi/internal/waf"
)

// detectionScore puts what a detecting rule found above any other match.
const detectionScore = 1000

type Primary struct {
	// RuleID and RulePhase name the rule that found Value in Variable. They are
	// empty when no rule that blocks or scores a request did.
	RuleID    int
	RulePhase string
	Variable  string
	Value     string
}

// IsAnomalyEvaluationRule reports whether the rule is one of the CRS rules that
// compare the anomaly score with the threshold. They block a request for what
// other rules found.
func IsAnomalyEvaluationRule(ruleID int) bool {
	switch ruleID / 1000 {
	case 949, 959, 980:
		return true
	default:
		return false
	}
}

func SelectPrimary(matches []waf.Match, interruptionRuleID int, maxValueBytes int) (Primary, bool) {
	best := Primary{}
	bestScore := -1
	found := false
	evaluated := IsAnomalyEvaluationRule(interruptionRuleID)

	for _, matched := range matches {
		isInterruptionRule := interruptionRuleID > 0 && matchedRuleID(matched) == interruptionRuleID
		for _, md := range matched.MatchedData {
			primary, ok := normalizePrimary(md, maxValueBytes)
			if !ok {
				continue
			}
			score := scorePrimary(primary, isInterruptionRule)
			if evaluated && scoresRequest(matched) || !evaluated && isInterruptionRule && isRequestVariable(primary.Variable) {
				primary.RuleID = matched.RuleID
				primary.RulePhase = matched.Phase
				score += detectionScore
			}
			if score > bestScore {
				best = primary
				bestScore = score
				found = true
			}
		}
	}

	if found {
		return best, true
	}
	return Primary{}, false
}

func normalizePrimary(md waf.MatchData, maxValueBytes int) (Primary, bool) {
	variable := strings.TrimSpace(md.Variable)
	// The key is the argument, header or cookie name chosen by the client.
	key := clampText(strings.TrimSpace(md.Key), maxValueBytes)
	if variable != "" && key != "" {
		variable += ":" + key
	}

	value := clampText(strings.TrimSpace(md.Value), maxValueBytes)
	if variable == "" && value == "" {
		return Primary{}, false
	}
	return Primary{
		Variable: variable,
		Value:    value,
	}, true
}

// scoresRequest reports whether the rule adds to the anomaly score. The CRS rules
// that do have a severity, and those that prepare the transaction have none.
func scoresRequest(matched waf.Match) bool {
	return matched.Severity != "" && matched.Severity != "unknown" && !IsAnomalyEvaluationRule(matched.RuleID)
}

func isRequestVariable(variable string) bool {
	return variable != "" && !isTXBookkeepingVariable(variable)
}

func matchedRuleID(matched waf.Match) int {
	return matched.RuleID
}

func scorePrimary(match Primary, isInterruptionRule bool) int {
	score := matchVariableSignalScore(match.Variable)
	if match.Value != "" {
		score += 10
	}
	if isInterruptionRule {
		score += 1
	}
	return score
}

func isTXBookkeepingVariable(variable string) bool {
	trimmed := strings.TrimSpace(variable)
	return trimmed == "TX" || strings.HasPrefix(trimmed, "TX:")
}

func matchVariableSignalScore(variable string) int {
	trimmed := strings.TrimSpace(strings.ToUpper(variable))
	switch {
	case trimmed == "":
		return 0
	case isTXBookkeepingVariable(trimmed):
		return 1
	case strings.HasPrefix(trimmed, "ARGS"),
		strings.HasPrefix(trimmed, "QUERY_STRING"),
		strings.HasPrefix(trimmed, "REQUEST_BODY"),
		strings.HasPrefix(trimmed, "REQUEST_COOKIES"),
		strings.HasPrefix(trimmed, "XML"),
		strings.HasPrefix(trimmed, "JSON"),
		strings.HasPrefix(trimmed, "MULTIPART"),
		strings.HasPrefix(trimmed, "FILES"):
		return 400
	case strings.HasPrefix(trimmed, "REQUEST_HEADERS"):
		return 260
	case strings.HasPrefix(trimmed, "REQUEST_URI"),
		strings.HasPrefix(trimmed, "REQUEST_LINE"),
		strings.HasPrefix(trimmed, "REQUEST_BASENAME"):
		return 220
	case strings.HasPrefix(trimmed, "REQUEST_FILENAME"):
		return 120
	default:
		return 180
	}
}

func clampText(v string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(v) <= max {
		return v
	}
	// Cut on a character boundary. A byte cut can leave a partial UTF-8
	// sequence, which a text column may reject.
	cut := max
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(v[cut]); i++ {
		cut--
	}
	return v[:cut]
}
