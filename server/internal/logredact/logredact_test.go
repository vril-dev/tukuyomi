package logredact

import (
	"testing"

	"tukuyomi/internal/config"
)

func TestRedaction(t *testing.T) {
	query, matched := config.RequestLogQueryValues, config.RequestLogMatchedValues
	t.Cleanup(func() { config.RequestLogQueryValues, config.RequestLogMatchedValues = query, matched })

	config.RequestLogQueryValues, config.RequestLogMatchedValues = false, false
	for in, want := range map[string]string{
		"":                       "",
		"a=1&token=s3cret&b=":    "a=[redacted]&token=[redacted]&b=",
		"s3cret":                 "[redacted]",
		"a=x=y&&b":               "a=[redacted]&&[redacted]",
		"redirect=%2Fp%3Ft%3D1;": "redirect=[redacted]",
	} {
		if got := Query(in); got != want {
			t.Errorf("Query(%q)=%q want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"/p":         "/p",
		"/p?":        "/p?",
		"/p?a=1?b=2": "/p?a=[redacted]",
	} {
		if got := URI(in); got != want {
			t.Errorf("URI(%q)=%q want %q", in, got, want)
		}
	}
	if got := MatchedValue("1 or 1=1"); got != "[redacted]" {
		t.Errorf("MatchedValue=%q", got)
	}

	if got := RewrittenQuery("a=1&api_key=s3cret", "a=1"); got != "a=[redacted]&api_key=[redacted]" {
		t.Errorf("RewrittenQuery=%q", got)
	}

	config.RequestLogQueryValues, config.RequestLogMatchedValues = true, true
	for in, want := range map[string]string{
		"":                   "",
		"a=1&b=2":            "a=1&b=2",
		"a=1&api_key=s3cret": "a=1&api_key=[redacted]",
		"b=s3cret":           "b=[redacted]",
	} {
		if got := RewrittenQuery(in, "b=2&a=1"); got != want {
			t.Errorf("RewrittenQuery(%q) with query_values=%q want %q", in, got, want)
		}
	}
	if got := URI("/p?a=1"); got != "/p?a=1" {
		t.Errorf("URI with query_values=%q", got)
	}
	if got := MatchedValue("1 or 1=1"); got != "1 or 1=1" {
		t.Errorf("MatchedValue with matched_values=%q", got)
	}
}
