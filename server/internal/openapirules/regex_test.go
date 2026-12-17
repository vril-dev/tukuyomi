package openapirules

import (
	"regexp"
	"strings"
	"testing"
)

func TestConvertPatternKeepsMeaningUnderCorazaFlags(t *testing.T) {
	expr, err := convertPattern(`^[a-z"]+$`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(expr, `"`) {
		t.Fatalf("quote left in %q", expr)
	}
	re := regexp.MustCompile("(?sm)" + expr)
	for value, want := range map[string]bool{`ab"c`: true, "ab\nzz": false, "AB": false} {
		if re.MatchString(value) != want {
			t.Fatalf("%q: match = %v, want %v", value, !want, want)
		}
	}
	for _, bad := range []string{`(?=x)`, `(a)\1`, `abc\`} {
		if _, err := convertPattern(bad); err == nil {
			t.Fatalf("pattern %q accepted", bad)
		}
	}
}

func TestConvertPatternKeepsPercentOutOfMacros(t *testing.T) {
	expr, err := convertPattern(`^a%{b}[%]\%$`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(expr, "%") {
		t.Fatalf("%% left in %q", expr)
	}
	if !regexp.MustCompile("(?sm)" + expr).MatchString("a%{b}%%") {
		t.Fatalf("%q does not match the text it was written for", expr)
	}
}

func TestLiteralRegexEscapesEverythingRisky(t *testing.T) {
	expr := alternation([]string{"a\"b", "%{x}", "c\nd", "e f", "日本"})
	for _, bad := range []string{`"`, "%", "\n", " "} {
		if strings.Contains(expr, bad) {
			t.Fatalf("%q left in %q", bad, expr)
		}
	}
	re := regexp.MustCompile("(?sm)" + expr)
	for _, v := range []string{"a\"b", "%{x}", "c\nd", "e f", "日本"} {
		if !re.MatchString(v) {
			t.Fatalf("%q does not match its own expression", v)
		}
	}
	if re.MatchString("a\"bX") {
		t.Fatal("expression is not anchored")
	}
}

func TestIntegerDigitsFollowTheBounds(t *testing.T) {
	one, hundred := int64(1), int64(100)
	digits, negative := integerDigits(ValueRule{Type: TypeInteger, Min: &one, Max: &hundred})
	if digits != 3 || negative {
		t.Fatalf("digits = %d, negative = %v", digits, negative)
	}
	digits, negative = integerDigits(ValueRule{Type: TypeInteger, Format: "int32"})
	if digits != 10 || !negative {
		t.Fatalf("int32: digits = %d, negative = %v", digits, negative)
	}
}

func TestLengthRegexStopsAtTheRE2Limit(t *testing.T) {
	if _, ok := lengthRegex(0, 1000); !ok {
		t.Fatal("1000 should be supported")
	}
	if _, ok := lengthRegex(0, 1001); ok {
		t.Fatal("1001 is beyond RE2's repeat limit")
	}
}
