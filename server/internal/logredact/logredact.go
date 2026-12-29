// Package logredact removes values that may hold credentials or personal data
// from log lines and events, as observability.request_log decides.
package logredact

import (
	"strings"

	"tukuyomi/internal/config"
)

const marker = "[redacted]"

// Query returns a raw query string for a log. The names of the parameters
// stay, because they tell which page was asked for and which input a rule
// matched. A parameter without "=" may be a token, so it counts as a value.
func Query(raw string) string {
	if raw == "" || config.RequestLogQueryValues {
		return raw
	}
	parts := strings.Split(raw, "&")
	for i, part := range parts {
		name, value, hasValue := strings.Cut(part, "=")
		switch {
		case !hasValue && part != "":
			parts[i] = marker
		case value != "":
			parts[i] = name + "=" + marker
		}
	}
	return strings.Join(parts, "&")
}

// URI is Query for the query part of a request target.
func URI(raw string) string {
	path, query, found := strings.Cut(raw, "?")
	if !found {
		return raw
	}
	return path + "?" + Query(query)
}

// MatchedValue returns the text that a WAF rule matched for a log.
func MatchedValue(value string) string {
	if value == "" || config.RequestLogMatchedValues {
		return value
	}
	return marker
}
