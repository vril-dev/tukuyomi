package fptunerllm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testKey   = "provider-test-key"
	testEvent = `{"rule_id":942190,"matched_value":"<b>union select</b>"}`

	proposalText = `{"decision":"proposal","title":"t","summary":"s","reason":"r","confidence":0.8}`
	refusalText  = `{"decision":"no_proposal","title":"","summary":"","reason":"attack","confidence":0.97}`
)

type apiCase struct {
	name     string
	provider string
	path     string
	model    string
	answer   func(text string) string
	cut      string
	effort   string
	schema   bool
}

var apiCases = []apiCase{
	{
		name: "claude", provider: ProviderClaude, path: "/v1/messages", model: DefaultClaudeModel, schema: true,
		answer: func(text string) string {
			return fmt.Sprintf(`{"stop_reason":"end_turn","content":[{"type":"thinking","thinking":""},{"type":"text","text":%q}]}`, text)
		},
		cut:    `{"stop_reason":"max_tokens","content":[{"type":"thinking","thinking":""}]}`,
		effort: `"effort":"low"`,
	},
	{
		name: "openai responses", provider: ProviderOpenAI, path: "/v1/responses", model: DefaultOpenAIModel, schema: true,
		answer: func(text string) string {
			return fmt.Sprintf(`{"status":"completed","incomplete_details":null,"output":[{"type":"reasoning","summary":[]},{"type":"message","content":[{"type":"output_text","text":%q}]}]}`, text)
		},
		cut:    `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[]}`,
		effort: `"reasoning":{"effort":"low"}`,
	},
	{
		name: "openai chat", provider: ProviderOpenAI, path: "/v1/chat/completions", model: DefaultOpenAIModel,
		answer: func(text string) string {
			return fmt.Sprintf(`{"choices":[{"finish_reason":"stop","message":{"content":%q}}]}`, text)
		},
		cut:    `{"choices":[{"finish_reason":"length","message":{"content":"{"}}]}`,
		effort: `"reasoning_effort":"low"`,
	},
}

type reply struct {
	status int
	body   string
}

// startAPI answers the requests with the replies in turn and repeats the last one.
func startAPI(t *testing.T, replies ...reply) (*httptest.Server, *[]*http.Request, *[]string) {
	t.Helper()
	oldDelay := retryDelay
	retryDelay = time.Millisecond
	t.Cleanup(func() { retryDelay = oldDelay })
	requests, bodies := &[]*http.Request{}, &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		next := replies[min(len(*requests), len(replies)-1)]
		*requests, *bodies = append(*requests, r), append(*bodies, string(raw))
		w.WriteHeader(next.status)
		_, _ = io.WriteString(w, next.body)
	}))
	t.Cleanup(srv.Close)
	return srv, requests, bodies
}

func TestJudgeRequestAndAnswer(t *testing.T) {
	for _, tc := range apiCases {
		t.Run(tc.name, func(t *testing.T) {
			srv, requests, bodies := startAPI(t, reply{200, tc.answer(proposalText)}, reply{200, tc.answer(refusalText)})
			cfg := Config{Provider: tc.provider, Endpoint: srv.URL + tc.path, APIKey: testKey}

			got, err := Judge(context.Background(), cfg, []byte(testEvent))
			if want := (Answer{DecisionProposal, "t", "s", "r", 0.8}); err != nil || got != want {
				t.Fatalf("answer=%+v err=%v want=%+v", got, err, want)
			}
			cfg.Model, cfg.Effort = "other-model", "low"
			got, err = Judge(context.Background(), cfg, []byte(testEvent))
			if want := (Answer{DecisionNoProposal, "", "", "attack", 0.97}); err != nil || got != want {
				t.Fatalf("answer=%+v err=%v want=%+v", got, err, want)
			}

			for i, model := range []string{tc.model, "other-model"} {
				req, body := (*requests)[i], (*bodies)[i]
				if req.Method != http.MethodPost || req.URL.Path != tc.path || req.Header.Get("Content-Type") != "application/json" {
					t.Errorf("request %s %s %v", req.Method, req.URL.Path, req.Header)
				}
				if key := req.Header.Get("x-api-key") + strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "); key != testKey {
					t.Errorf("credential=%q", key)
				}
				var in map[string]any
				if err := json.Unmarshal([]byte(body), &in); err != nil {
					t.Fatal(err)
				}
				if in["model"] != model {
					t.Errorf("model=%v want=%s", in["model"], model)
				}
				// Current models answer 400 to a sampling parameter.
				for _, name := range []string{"temperature", "top_p", "top_k"} {
					if _, ok := in[name]; ok {
						t.Errorf("request has %s", name)
					}
				}
				if tc.path == "/v1/responses" && in["store"] != false {
					t.Errorf("store=%v: the provider would keep the event", in["store"])
				}
				if strings.Contains(body, `"json_schema"`) != tc.schema {
					t.Errorf("structured output: want=%v body=%s", tc.schema, body)
				}
				if want := i == 1; strings.Contains(body, tc.effort) != want || strings.Contains(body, `effort`) != want {
					t.Errorf("effort: want=%v body=%s", want, body)
				}
				if !strings.Contains(body, "union select") || strings.Contains(body, testKey) {
					t.Errorf("body=%s", body)
				}
			}
		})
	}
}

func TestJudgeRetries(t *testing.T) {
	claude := apiCases[0]
	ok := reply{200, claude.answer(proposalText)}
	for _, tc := range []struct {
		name  string
		first reply
		tries int
		want  string // error when the first reply repeats
	}{
		{"rate limit", reply{429, `{"error":{"message":"slow down"}}`}, 2, "HTTP 429: slow down"},
		{"overloaded", reply{529, `<html>`}, 2, "HTTP 529: no error message"},
		{"broken JSON", reply{200, claude.answer(`{"decision" "proposal"}`)}, 2, "not valid JSON"},
		{"no JSON", reply{200, claude.answer("I cannot tell.")}, 2, "no JSON object"},
		{"unknown decision", reply{200, claude.answer(`{"decision":"reject","summary":"attack"}`)}, 2, "neither proposal nor no_proposal"},
		{"bad request", reply{400, `{"error":{"message":"unknown model"}}`}, 1, "HTTP 400: unknown model"},
		{"bad key", reply{401, `{"error":{"message":"wrong key ` + testKey + `"}}`}, 1, "HTTP 401: wrong key [redacted]"},
		{"refusal", reply{200, `{"stop_reason":"refusal","content":[]}`}, 1, `stopped before the end of the answer: "refusal"`},
		{"cut", reply{200, claude.cut}, 1, "max_tokens"},
		{"other document", reply{200, `[]`}, 1, "invalid response"},
		{"too long", reply{200, strings.Repeat(" ", maxResponseBytes+1)}, 1, "longer than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, requests, _ := startAPI(t, tc.first)
			cfg := Config{Provider: ProviderClaude, Endpoint: srv.URL, APIKey: testKey}
			_, err := Judge(context.Background(), cfg, []byte(testEvent))
			if err == nil || !strings.Contains(err.Error(), tc.want) || len(*requests) != tc.tries {
				t.Fatalf("err=%v requests=%d want %q after %d", err, len(*requests), tc.want, tc.tries)
			}
			if strings.Contains(err.Error(), testKey) || strings.Contains(err.Error(), srv.URL) {
				t.Fatalf("err=%v", err)
			}

			srv, _, _ = startAPI(t, tc.first, ok)
			cfg.Endpoint = srv.URL
			if got, err := Judge(context.Background(), cfg, []byte(testEvent)); (err == nil) != (tc.tries == 2) {
				t.Fatalf("then a good answer: answer=%+v err=%v", got, err)
			}
		})
	}
	for _, tc := range apiCases[1:] {
		srv, requests, _ := startAPI(t, reply{200, tc.cut})
		_, err := Judge(context.Background(), Config{Provider: tc.provider, Endpoint: srv.URL + tc.path}, []byte(testEvent))
		if err == nil || !strings.Contains(err.Error(), "stopped before the end") || len(*requests) != 1 {
			t.Fatalf("%s: err=%v requests=%d", tc.name, err, len(*requests))
		}
	}
	srv, _, _ := startAPI(t, reply{200, `{"status":"completed","output":[{"type":"message","content":[{"type":"refusal","refusal":"no"}]}]}`})
	if _, err := Judge(context.Background(), Config{Provider: ProviderOpenAI, Endpoint: srv.URL}, []byte(testEvent)); err == nil || !strings.Contains(err.Error(), "refusal") {
		t.Fatalf("refusal: err=%v", err)
	}
}

func TestJudgeDoesNotFollowARedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("the other server got the key %q", r.Header.Get("x-api-key"))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	_, err := Judge(context.Background(), Config{Provider: ProviderClaude, Endpoint: srv.URL, APIKey: testKey}, []byte(testEvent))
	if err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("err=%v", err)
	}
}

func TestJudgeStopsAtTheDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Judge(ctx, Config{Provider: ProviderClaude, Endpoint: srv.URL}, []byte(testEvent))
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %s", err, time.Since(start))
	}
}

func TestJudgeConfig(t *testing.T) {
	for _, cfg := range []Config{{Provider: ProviderClaude}, {Provider: ProviderOpenAI}} {
		if _, err := Judge(context.Background(), cfg, []byte(testEvent)); err == nil || !strings.Contains(err.Error(), "api_key is required") {
			t.Errorf("%s without a key: err=%v", cfg.Provider, err)
		}
	}
	if _, err := Judge(context.Background(), Config{Provider: "other", APIKey: testKey}, nil); err == nil {
		t.Error("an unknown provider was accepted")
	}
	for provider, want := range map[string]string{ProviderClaude: defaultClaudeEndpoint, ProviderOpenAI: defaultOpenAIEndpoint} {
		if got, err := selectAPI(Config{Provider: provider, APIKey: testKey}); err != nil || got.endpoint != want {
			t.Errorf("%s: endpoint=%q err=%v", provider, got.endpoint, err)
		}
	}
	for endpoint, valid := range map[string]bool{
		"https://llm.example/v1/responses": true,
		"http://127.0.0.1:8000/v1":         true,
		"llm.example/v1":                   false,
		"ftp://llm.example/":               false,
		"https://":                         false,
		"https://user:pass@llm.example/":   false,
		"https://llm.example/%zz":          false,
	} {
		if err := ValidateEndpoint(endpoint); (err == nil) != valid {
			t.Errorf("%s: err=%v want valid=%v", endpoint, err, valid)
		}
	}
}

// With the decision first, a small model at a low effort took an SQL injection
// inside ordinary text for a false positive.
func TestAnswerHasTheReasonBeforeTheDecision(t *testing.T) {
	for name, text := range map[string]string{"schema": string(answerSchema), "prompt": systemPrompt[strings.Index(systemPrompt, "Return exactly"):]} {
		reason, decision := strings.Index(text, `"reason"`), strings.Index(text, `"decision"`)
		if reason < 0 || decision < reason {
			t.Errorf("%s: reason at %d, decision at %d", name, reason, decision)
		}
	}
}

func TestParseAnswerAcceptsTextAroundTheObject(t *testing.T) {
	got, err := parseAnswer("```json\n{\"decision\":\"Proposal\",\"confidence\":\"medium\"}\n```")
	if err != nil || got != (Answer{Decision: DecisionProposal}) {
		t.Fatalf("answer=%+v err=%v", got, err)
	}
}
