package edgeconfigsnapshot

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// ErrInvalidResponse is the error of an admin API response that cannot be
// checked for secrets.
var ErrInvalidResponse = errors.New("response cannot be redacted")

// ResponseRedaction names a node of an admin API response that may hold a
// secret.
type ResponseRedaction struct {
	// Path is dotted, as in the redaction rules of the domains. An empty path is
	// the response itself.
	Path string
	// Domain applies the rules of a configuration domain to the node, which is
	// the configuration as an object or as JSON text.
	Domain string
	// Kind applies to a node without a Domain.
	Kind ResponseKind
}

type ResponseKind int

const (
	// ResponseValue replaces the node.
	ResponseValue ResponseKind = iota
	// ResponseURL replaces the secrets of a URL.
	ResponseURL
	// ResponseFeedURL replaces the path of a URL too, where some feed providers
	// put a key.
	ResponseFeedURL
	// ResponseText replaces the secrets of the URLs in a message.
	ResponseText
	// ResponseBlank empties a text. The ETag of a configuration is a hash of its
	// secrets too, so a short one can be guessed from it.
	ResponseBlank
	// ResponseRefused stands for a response that cannot be redacted, such as a
	// file of an application.
	ResponseRefused
)

// RedactResponse replaces the secrets of an admin API response. It fails when
// the response or a configuration in it cannot be read, so that nothing is sent
// unchecked.
func RedactResponse(raw []byte, rules []ResponseRedaction) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil || len(bytes.TrimSpace(raw[decoder.InputOffset():])) != 0 {
		return nil, ErrInvalidResponse
	}
	for _, rule := range rules {
		if rule.Kind == ResponseRefused {
			return nil, ErrInvalidResponse
		}
		if err := applyResponseRedaction(&root, rule); err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(root); err != nil {
		return nil, ErrInvalidResponse
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}

func applyResponseRedaction(root *any, rule ResponseRedaction) error {
	if rule.Path == "" {
		redacted, err := redactResponseNode(rule, *root)
		if err == nil {
			*root = redacted
		}
		return err
	}
	var firstErr error
	walkRedactionPath(*root, strings.Split(rule.Path, "."), "", func(_ string, value any, set func(any)) {
		redacted, err := redactResponseNode(rule, value)
		if err != nil {
			firstErr = err
			return
		}
		set(redacted)
	})
	return firstErr
}

func redactResponseNode(rule ResponseRedaction, value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	if rule.Domain != "" {
		return redactResponseDomain(rule.Domain, value)
	}
	text, isText := value.(string)
	switch {
	case isText && text == "":
		return value, nil
	case rule.Kind == ResponseURL && isText:
		return RedactURL(text), nil
	case rule.Kind == ResponseFeedURL && isText:
		return RedactFeedURL(text), nil
	case rule.Kind == ResponseText && isText:
		return RedactURLsInText(text), nil
	case rule.Kind == ResponseBlank && isText:
		return "", nil
	}
	return RedactedValue, nil
}

func redactResponseDomain(domain string, value any) (any, error) {
	rules, ok := domainRedactions[domain]
	if !ok {
		return nil, ErrNoRedactionPolicy
	}
	text, isText := value.(string)
	if !isText {
		redactForReader(value, rules)
		return value, nil
	}
	if strings.TrimSpace(text) == "" {
		return value, nil
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	var root any
	if err := decoder.Decode(&root); err != nil || strings.TrimSpace(text[decoder.InputOffset():]) != "" {
		return nil, ErrInvalidResponse
	}
	redactForReader(root, rules)
	var redacted bytes.Buffer
	encoder := json.NewEncoder(&redacted)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(root); err != nil {
		return nil, ErrInvalidResponse
	}
	var out bytes.Buffer
	if err := json.Indent(&out, bytes.TrimSpace(redacted.Bytes()), "", "  "); err != nil {
		return nil, ErrInvalidResponse
	}
	return out.String(), nil
}

// redactForReader applies the rules of a domain more strictly than a snapshot or
// an export, which somebody has to complete again: whoever only reads types
// nothing back, so a header or a parameter is hidden whatever its name is.
func redactForReader(root any, rules []redaction) {
	for _, rule := range rules {
		switch rule.kind {
		case redactNamedCredentials:
			applyRedaction(root, redaction{path: rule.path + ".*"})
		case redactFeedURL:
			walkRedactionPath(root, strings.Split(rule.path, "."), "", func(_ string, value any, set func(any)) {
				if text, ok := value.(string); ok {
					set(RedactFeedURL(text))
				} else if value != nil {
					set(RedactedValue)
				}
			})
		default:
			applyRedaction(root, rule)
		}
	}
}

// RedactURL replaces the parts of a URL that hold credentials and tokens. A URL
// that has been through it stays as it is. The marker is no valid user
// information, so it is taken out before the URL is read.
func RedactURL(raw string) string {
	plain := strings.ReplaceAll(raw, RedactedValue, "redacted")
	if redacted := redactURLSecrets(plain); redacted != plain {
		return redacted
	}
	return raw
}

// RedactFeedURL is RedactURL that keeps no more than the scheme and the host. A
// feed can also be a local file, whose path is no secret.
func RedactFeedURL(raw string) string {
	redacted := RedactURL(raw)
	scheme, rest, ok := strings.Cut(redacted, "://")
	if !ok {
		return redacted
	}
	authority, path, _ := strings.Cut(rest, "/")
	if path == "" || strings.ContainsAny(authority, "?#") {
		return redacted
	}
	return scheme + "://" + authority + "/" + RedactedValue
}

// The quote and the angle brackets end a URL in the messages of net/http and
// net/url.
var urlInText = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s"<>]+`)

// RedactURLsInText applies RedactURL to the URLs of a message.
func RedactURLsInText(text string) string {
	return urlInText.ReplaceAllStringFunc(text, func(found string) string {
		// Punctuation of the sentence behind the URL is not part of it.
		trimmed := strings.TrimRight(found, `:,.)'`)
		return RedactURL(trimmed) + found[len(trimmed):]
	})
}
