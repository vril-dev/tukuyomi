package edgeconfigsnapshot

import (
	"errors"
	"strings"
	"testing"
)

func TestRedactResponse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		rules []ResponseRedaction
		want  string
	}{
		{"value", `{"env":{"A":"s","B":""},"n":1}`, []ResponseRedaction{{Path: "env.*"}}, `{"env":{"A":"[redacted]","B":""},"n":1}`},
		{"list", `{"args":["-k","s"]}`, []ResponseRedaction{{Path: "args.*"}}, `{"args":["[redacted]","[redacted]"]}`},
		{"url", `{"a":[{"url":"http://u:p@h:1/x?t=1"},{"url":"http://h/x"},{"url":""}]}`, []ResponseRedaction{{Path: "a.*.url", Kind: ResponseURL}},
			`{"a":[{"url":"http://[redacted]@h:1/x?[redacted]"},{"url":"http://h/x"},{"url":""}]}`},
		{"text", `{"e":"Get \"http://u:p@h/x?t=1\": dial tcp"}`, []ResponseRedaction{{Path: "e", Kind: ResponseText}}, `{"e":"Get \"http://[redacted]@h/x?[redacted]\": dial tcp"}`},
		{"blank", `{"etag":"abc"}`, []ResponseRedaction{{Path: "etag", Kind: ResponseBlank}}, `{"etag":""}`},
		{"feed url", `{"u":["https://h.example/v2/KEY/recent.csv","https://u:p@h.example?k=1","https://h.example/","conf/feed.txt",""]}`, []ResponseRedaction{{Path: "u.*", Kind: ResponseFeedURL}},
			`{"u":["https://h.example/[redacted]","https://[redacted]@h.example?[redacted]","https://h.example/","conf/feed.txt",""]}`},
		{"every header", `{"raw":"{\"health_check_headers\":{\"X-From-Proxy\":\"s\"}}"}`, []ResponseRedaction{{Path: "raw", Domain: "proxy"}},
			`{"raw":"{\n  \"health_check_headers\": {\n    \"X-From-Proxy\": \"[redacted]\"\n  }\n}"}`},
		{"feed of a domain", `{"c":{"default":{"feed_urls":["https://h.example/KEY/a.txt"]}}}`, []ResponseRedaction{{Path: "c", Domain: "ip_reputation_rules"}},
			`{"c":{"default":{"feed_urls":["https://h.example/[redacted]"]}}}`},
		{"domain object", `{"tasks":{"tasks":[{"name":"a","env":{"K":"s"},"command":"c"}]}}`, []ResponseRedaction{{Path: "tasks", Domain: "scheduled_tasks"}},
			`{"tasks":{"tasks":[{"command":"[redacted]","env":{"K":"[redacted]"},"name":"a"}]}}`},
		{"domain text", `{"raw":"{\"tasks\":[{\"env\":{\"K\":\"s\"}}]}"}`, []ResponseRedaction{{Path: "raw", Domain: "scheduled_tasks"}},
			`{"raw":"{\n  \"tasks\": [\n    {\n      \"env\": {\n        \"K\": \"[redacted]\"\n      }\n    }\n  ]\n}"}`},
		{"whole response", `{"tasks":[{"command":"c"}]}`, []ResponseRedaction{{Domain: "scheduled_tasks"}}, `{"tasks":[{"command":"[redacted]"}]}`},
		{"missing, null and empty", `{"raw":"","n":null}`, []ResponseRedaction{{Path: "raw", Domain: "proxy"}, {Path: "n"}, {Path: "x.*.y"}}, `{"n":null,"raw":""}`},
		{"numbers and markup", `{"id":9007199254740993,"t":"<a>&"}`, []ResponseRedaction{{Path: "x"}}, `{"id":9007199254740993,"t":"<a>&"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RedactResponse([]byte(tc.raw), tc.rules)
			if err != nil || string(got) != tc.want {
				t.Fatalf("got %s err=%v\nwant %s", got, err, tc.want)
			}
		})
	}
}

func TestRedactResponseRefusesWhatItCannotRead(t *testing.T) {
	for name, tc := range map[string]struct {
		raw  string
		rule ResponseRedaction
	}{
		"not JSON":              {`S3CRET`, ResponseRedaction{Path: "raw"}},
		"a second value":        {`{} {"raw":"S3CRET"}`, ResponseRedaction{Path: "raw"}},
		"configuration text":    {`{"raw":"{S3CRET"}`, ResponseRedaction{Path: "raw", Domain: "proxy"}},
		"two values in a text":  {`{"raw":"{} S3CRET"}`, ResponseRedaction{Path: "raw", Domain: "proxy"}},
		"a file":                {`{"raw":"S3CRET"}`, ResponseRedaction{Kind: ResponseRefused}},
		"domain without policy": {`{"raw":"{}"}`, ResponseRedaction{Path: "raw", Domain: "unknown"}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := RedactResponse([]byte(tc.raw), []ResponseRedaction{tc.rule})
			if err == nil || got != nil {
				t.Fatalf("got %s err=%v, want an error and no body", got, err)
			}
			if strings.Contains(err.Error(), "S3CRET") {
				t.Fatalf("the error quotes the response: %v", err)
			}
			if name != "domain without policy" && !errors.Is(err, ErrInvalidResponse) {
				t.Fatalf("err=%v want %v", err, ErrInvalidResponse)
			}
		})
	}
}

func TestRedactURLKeepsWhatHasBeenRedacted(t *testing.T) {
	once := RedactURL("https://u:p@h.example/x?token=1")
	if once != "https://[redacted]@h.example/x?[redacted]" {
		t.Fatalf("RedactURL = %q", once)
	}
	if twice := RedactURL(once); twice != once {
		t.Fatalf("second pass = %q want %q", twice, once)
	}
	if mixed := RedactURL("https://[redacted]@h.example/x?token=S3CRET"); mixed != once {
		t.Fatalf("a secret next to the marker = %q want %q", mixed, once)
	}
	for _, kept := range []string{RedactedValue, "https://h.example/[redacted]"} {
		if got := RedactURL(kept); got != kept {
			t.Fatalf("RedactURL(%q) = %q", kept, got)
		}
	}
	text := RedactURLsInText("a https://u:p@h.example/x?t=1, then http://h.example/y.")
	if want := "a https://[redacted]@h.example/x?[redacted], then http://h.example/y."; text != want {
		t.Fatalf("RedactURLsInText = %q want %q", text, want)
	}
}
