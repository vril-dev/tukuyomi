package openapirules

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Coraza before 3.9.0 compiles @rx arguments with the (?sm) flags, so ^ and $
// match at every line break; 3.9.0 uses (?s). Generated value checks therefore
// anchor with \A and \z, which always mean the start and end of the whole value.
const (
	rxStart = `\A`
	rxEnd   = `\z`
)

// maxRuneRepeat is the largest repeat count RE2 accepts in {n,m}.
const maxRuneRepeat = 1000

// formatRegex holds the expressions for string formats that the rules check.
// They are written without anchors.
var formatRegex = map[string]string{
	"uuid":      `[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}`,
	"date":      `[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])`,
	"date-time": `[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])[Tt](?:[01][0-9]|2[0-3]):[0-5][0-9]:(?:[0-5][0-9]|60)(?:\.[0-9]{1,9})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])`,
	"ipv4":      `(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])`,
	"ipv6":      `[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*`,
	"byte":      `(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?`,
	"email":     `[^@\s]+@[^@\s]+`,
	"hostname":  `[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*`,
}

// formatMaxLength is the longest value of a format whose length is bounded.
// Strings in these formats need no default maximum length.
var formatMaxLength = map[string]int{
	"uuid":      36,
	"date":      10,
	"date-time": 35,
	"ipv4":      15,
	"ipv6":      45,
}

// closedFormats are formats whose values use only a fixed set of characters
// that cannot carry an injection payload. Once such a value has passed its
// check, the CRS no longer needs to inspect it.
var closedFormats = map[string]bool{
	"uuid":      true,
	"date":      true,
	"date-time": true,
	"ipv4":      true,
	"ipv6":      true,
}

// knownIgnoredFormats are formats that need no check of their own.
var knownIgnoredFormats = map[string]bool{
	"int32":         true,
	"int64":         true,
	"float":         true,
	"double":        true,
	"password":      true,
	"binary":        true,
	"uri":           true,
	"uri-reference": true,
	"url":           true,
}

const (
	integerRegexBody = `[0-9]`
	numberRegex      = `-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?`
	booleanRegex     = `(?:true|false)`
)

// anchored wraps an unanchored expression so that it must match the whole
// value.
func anchored(expr string) string {
	return rxStart + "(?:" + expr + ")" + rxEnd
}

// literalSafe are the ASCII punctuation characters that mean themselves in a
// regular expression outside a character class and are safe inside a
// double-quoted SecLang operator.
const literalSafe = "_-/:@,=~!&"

// literalRegex returns an expression that matches s exactly. ASCII letters,
// digits and literalSafe are kept; every other ASCII character becomes a
// \x{..} escape, so the result never holds a quote, a percent sign, a space
// or a line break. Characters outside ASCII are kept as they are.
func literalRegex(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteString(`\x{fffd}`)
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', strings.ContainsRune(literalSafe, r):
			b.WriteRune(r)
		case r < utf8.RuneSelf:
			fmt.Fprintf(&b, `\x{%x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// alternation matches any one of values exactly.
func alternation(values []string) string {
	parts := make([]string, 0, len(values))
	for _, v := range values {
		parts = append(parts, literalRegex(v))
	}
	return anchored(strings.Join(parts, "|"))
}

var errPatternQuote = errors.New("pattern ends with a lone backslash")

// convertPattern rewrites an OpenAPI pattern so that it can sit inside a
// double-quoted SecLang operator and keeps its meaning under the flags that
// Coraza adds, (?sm) or (?s). The pattern is searched for, as OpenAPI and JSON Schema specify,
// and its ^, $ and . keep their single-line meaning. "%" is written as
// \x{25}, because Coraza from 3.8.2 reads "%{" in an @rx argument as the start of
// a macro. It fails when Go's RE2 engine cannot compile the pattern, for
// example because it uses a look-ahead or a back-reference.
func convertPattern(p string) (string, error) {
	var b strings.Builder
	b.WriteString("(?-sm)")
	for i := 0; i < len(p); {
		r, size := utf8.DecodeRuneInString(p[i:])
		if r == '\\' {
			if i+1 >= len(p) {
				return "", errPatternQuote
			}
			next, nsize := utf8.DecodeRuneInString(p[i+1:])
			if next == '"' || next == '%' || next < 0x20 || next == 0x7f {
				fmt.Fprintf(&b, `\x{%x}`, next)
			} else {
				b.WriteRune('\\')
				b.WriteRune(next)
			}
			i += 1 + nsize
			continue
		}
		i += size
		switch {
		case r == utf8.RuneError && size == 1:
			return "", errors.New("pattern is not valid UTF-8")
		case r == '"' || r == '%' || r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x{%x}`, r)
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if _, err := regexp.Compile("(?sm)" + out); err != nil {
		return "", err
	}
	return out, nil
}

// lengthRegex matches values of minLen to maxLen characters. It returns
// false when the bounds are too large for RE2.
func lengthRegex(minLen, maxLen int) (string, bool) {
	if maxLen > maxRuneRepeat || minLen > maxRuneRepeat {
		return "", false
	}
	return fmt.Sprintf(`%s(?s:.){%d,%d}%s`, rxStart, minLen, maxLen, rxEnd), true
}

// minLengthRegex matches values of at least minLen characters.
func minLengthRegex(minLen int) (string, bool) {
	if minLen > maxRuneRepeat {
		return "", false
	}
	return fmt.Sprintf(`%s(?s:.){%d,}%s`, rxStart, minLen, rxEnd), true
}

// integerRegex matches an integer of at most digits digits.
func integerRegex(digits int, negative bool) string {
	sign := ""
	if negative {
		sign = "-?"
	}
	return fmt.Sprintf(`%s%s%s{1,%d}%s`, rxStart, sign, integerRegexBody, digits, rxEnd)
}

// valueRegex returns the expression a value must match for its type, format
// or enum, and whether the value is then made of a closed set of characters.
func valueRegex(v ValueRule) (expr string, closed bool) {
	if len(v.Enum) > 0 {
		return alternation(v.Enum), true
	}
	switch v.Type {
	case TypeInteger:
		digits, negative := integerDigits(v)
		return integerRegex(digits, negative), true
	case TypeNumber:
		return anchored(numberRegex), true
	case TypeBoolean:
		return anchored(booleanRegex), true
	case TypeString:
		if re, ok := formatRegex[v.Format]; ok {
			return anchored(re), closedFormats[v.Format]
		}
	}
	return "", false
}

// integerDigits is the number of digits an integer may have, taken from its
// bounds or its format. Values with more digits cannot be in range, and the
// limit keeps Coraza's numeric operators away from values that overflow.
func integerDigits(v ValueRule) (int, bool) {
	negative := v.Min == nil || *v.Min < 0
	digits := 19
	if v.Format == "int32" {
		digits = 10
	}
	if v.Min != nil && v.Max != nil {
		digits = max(decimalDigits(*v.Min), decimalDigits(*v.Max))
	}
	return digits, negative
}

func decimalDigits(n int64) int {
	if n < 0 {
		if n == -n {
			return 19
		}
		n = -n
	}
	d := 1
	for n >= 10 {
		n /= 10
		d++
	}
	return d
}
