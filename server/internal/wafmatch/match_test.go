package wafmatch

import (
	"strings"
	"testing"
	"unicode/utf8"

	"tukuyomi/internal/waf"
)

func TestSelectPrimary(t *testing.T) {
	t.Run("prefers interruption rule with non-empty value", func(t *testing.T) {
		matches := []waf.Match{
			{
				RuleID: 942100,
				MatchedData: []waf.MatchData{
					{Variable: "QUERY_STRING", Key: "q", Value: "fallback"},
				},
			},
			{
				RuleID: 920350,
				MatchedData: []waf.MatchData{
					{Variable: "REQUEST_BODY", Key: "id", Value: "123"},
				},
			},
		}

		got, ok := SelectPrimary(matches, 920350, 2048)
		if !ok {
			t.Fatal("expected primary match")
		}
		if got.Variable != "REQUEST_BODY:id" {
			t.Fatalf("variable=%q want=%q", got.Variable, "REQUEST_BODY:id")
		}
		if got.Value != "123" {
			t.Fatalf("value=%q want=123", got.Value)
		}
	})

	t.Run("prefers request-derived value over interruption tx bookkeeping", func(t *testing.T) {
		txScore := Primary{Variable: "TX:blocking_inbound_anomaly_score", Value: "25"}
		if scorePrimary(txScore, true) >= scorePrimary(Primary{Variable: "QUERY_STRING", Value: "<script>window.alert(1)</script>"}, false) {
			t.Fatal("request-derived query string should outrank TX anomaly score")
		}

		got, ok := SelectPrimary([]waf.Match{
			{
				RuleID: 941100,
				MatchedData: []waf.MatchData{
					{Variable: "QUERY_STRING", Value: "<script>window.alert(1)</script>"},
				},
			},
			{
				RuleID: 949110,
				MatchedData: []waf.MatchData{
					{Value: "25"},
				},
			},
		}, 949110, 2048)
		if !ok {
			t.Fatal("expected primary match")
		}
		if got.Variable != "QUERY_STRING" {
			t.Fatalf("variable=%q want=%q", got.Variable, "QUERY_STRING")
		}
		if got.Value != "<script>window.alert(1)</script>" {
			t.Fatalf("value=%q want payload", got.Value)
		}
	})

	t.Run("query string outranks interruption request filename", func(t *testing.T) {
		got, ok := SelectPrimary([]waf.Match{
			{
				RuleID: 941100,
				MatchedData: []waf.MatchData{
					{Variable: "QUERY_STRING", Value: "<script>window.alert(document.cookie);</script>"},
				},
			},
			{
				RuleID: 949110,
				MatchedData: []waf.MatchData{
					{Variable: "REQUEST_FILENAME", Value: "/"},
				},
			},
		}, 949110, 2048)
		if !ok {
			t.Fatal("expected primary match")
		}
		if got.Variable != "QUERY_STRING" {
			t.Fatalf("variable=%q want=%q", got.Variable, "QUERY_STRING")
		}
		if got.Value != "<script>window.alert(document.cookie);</script>" {
			t.Fatalf("value=%q want payload", got.Value)
		}
	})

	t.Run("args outrank request headers host noise", func(t *testing.T) {
		got, ok := SelectPrimary([]waf.Match{
			{
				RuleID: 920350,
				MatchedData: []waf.MatchData{
					{Variable: "REQUEST_HEADERS", Key: "Host", Value: "127.0.0.1"},
				},
			},
			{
				RuleID: 941100,
				MatchedData: []waf.MatchData{
					{Variable: "QUERY_STRING", Value: "<script>window.alert(document.cookie);</script>"},
				},
			},
			{
				RuleID: 949110,
				MatchedData: []waf.MatchData{
					{Variable: "REQUEST_FILENAME", Value: "/"},
				},
			},
		}, 949110, 2048)
		if !ok {
			t.Fatal("expected primary match")
		}
		if got.Variable != "QUERY_STRING" {
			t.Fatalf("variable=%q want=%q", got.Variable, "QUERY_STRING")
		}
		if got.Value != "<script>window.alert(document.cookie);</script>" {
			t.Fatalf("value=%q want payload", got.Value)
		}
	})

	t.Run("request filename still wins when it is the only useful signal", func(t *testing.T) {
		got, ok := SelectPrimary([]waf.Match{
			{
				RuleID: 930120,
				MatchedData: []waf.MatchData{
					{Variable: "REQUEST_FILENAME", Value: "/etc/passwd"},
				},
			},
		}, 930120, 2048)
		if !ok {
			t.Fatal("expected primary match")
		}
		if got.Variable != "REQUEST_FILENAME" {
			t.Fatalf("variable=%q want=%q", got.Variable, "REQUEST_FILENAME")
		}
		if got.Value != "/etc/passwd" {
			t.Fatalf("value=%q want=/etc/passwd", got.Value)
		}
	})

	t.Run("falls back to first normalized match when values are empty", func(t *testing.T) {
		matches := []waf.Match{
			{
				RuleID: 942100,
				MatchedData: []waf.MatchData{
					{Variable: "QUERY_STRING", Key: "q", Value: ""},
					{Variable: "REQUEST_BODY", Key: "id", Value: ""},
				},
			},
		}

		got, ok := SelectPrimary(matches, 942100, 2048)
		if !ok {
			t.Fatal("expected fallback primary match")
		}
		if got.Variable != "QUERY_STRING:q" {
			t.Fatalf("variable=%q want=%q", got.Variable, "QUERY_STRING:q")
		}
		if got.Value != "" {
			t.Fatalf("value=%q want empty", got.Value)
		}
	})
}

func TestSelectPrimaryNamesTheDetectingRule(t *testing.T) {
	match := func(ruleID int, severity, variable, key, value string) waf.Match {
		return waf.Match{RuleID: ruleID, Severity: severity, Phase: "request_body", MatchedData: []waf.MatchData{{Variable: variable, Key: key, Value: value}}}
	}
	setup := match(901340, "unknown", "REQBODY_PROCESSOR", "", "JSON")
	evaluation := match(949110, "unknown", "TX", "blocking_inbound_anomaly_score", "5")
	filename := match(930130, "critical", "REQUEST_FILENAME", "", "/.env")
	argument := match(942190, "critical", "ARGS", "q", "union select")
	header := match(920350, "warning", "REQUEST_HEADERS", "Host", "127.0.0.1")
	own := match(100004, "unknown", "REQUEST_URI", "", "/?q=1")

	for _, tc := range []struct {
		name         string
		matches      []waf.Match
		interruption int
		rule         int
		variable     string
	}{
		{"a rule without a severity does not detect", []waf.Match{setup, filename, evaluation}, 949110, 930130, "REQUEST_FILENAME"},
		{"strongest signal of the scoring rules", []waf.Match{setup, header, argument, evaluation}, 949110, 942190, "ARGS:q"},
		{"rule that blocks by itself", []waf.Match{setup, argument, own}, 100004, 100004, "REQUEST_URI"},
		{"nothing but the state of the transaction", []waf.Match{setup, evaluation}, 949110, 0, "REQBODY_PROCESSOR"},
		{"blocked by a rule on TX", []waf.Match{header, match(100779, "unknown", "TX", "flag", "1")}, 100779, 0, "REQUEST_HEADERS:Host"},
	} {
		got, ok := SelectPrimary(tc.matches, tc.interruption, 2048)
		if !ok || got.RuleID != tc.rule || got.Variable != tc.variable {
			t.Errorf("%s: got %+v want rule %d on %s", tc.name, got, tc.rule, tc.variable)
		}
		if wantPhase := map[bool]string{true: "request_body"}[tc.rule > 0]; got.RulePhase != wantPhase {
			t.Errorf("%s: phase=%q want=%q", tc.name, got.RulePhase, wantPhase)
		}
	}
}

func TestSelectPrimaryClampsValue(t *testing.T) {
	got, ok := SelectPrimary([]waf.Match{
		{
			RuleID: 941100,
			MatchedData: []waf.MatchData{
				{Variable: "QUERY_STRING", Value: "abcdef"},
			},
		},
	}, 941100, 3)
	if !ok {
		t.Fatal("expected primary match")
	}
	if got.Value != "abc" {
		t.Fatalf("value=%q want abc", got.Value)
	}
}

func TestSelectPrimaryClampsKeyOfVariable(t *testing.T) {
	got, ok := SelectPrimary([]waf.Match{
		{
			RuleID: 941100,
			MatchedData: []waf.MatchData{
				{Variable: "ARGS_NAMES", Key: strings.Repeat("k", 100*1024), Value: "v"},
			},
		},
	}, 941100, 2048)
	if !ok {
		t.Fatal("expected primary match")
	}
	if want := len("ARGS_NAMES:") + 2048; len(got.Variable) != want {
		t.Fatalf("variable is %d bytes, want %d", len(got.Variable), want)
	}
}

func TestClampTextKeepsRuneBoundary(t *testing.T) {
	if got := clampText("ab\u3042", 3); got != "ab" {
		t.Fatalf("3-byte character: got %q want %q", got, "ab")
	}
	if got := clampText("a\U0001F600", 3); got != "a" || !utf8.ValidString(got) {
		t.Fatalf("4-byte character: got %q want %q", got, "a")
	}
	if got := clampText("abc", 3); got != "abc" {
		t.Fatalf("within the limit: got %q", got)
	}
	if got := clampText("abc", 0); got != "" {
		t.Fatalf("limit zero: got %q", got)
	}
}
