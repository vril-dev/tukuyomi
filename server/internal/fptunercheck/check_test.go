package fptunercheck

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"tukuyomi/internal/config"
	"tukuyomi/internal/waf"
)

// The rules score a request and one blocks it, as CRS does. The rules after that one
// block by themselves, as those of tukuyomi.conf do.
const rulesForTest = `SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_FILENAME "@rx ." "id:901340,phase:1,pass,nolog,setvar:tx.score=0"
SecRule REQUEST_METHOD "!@within GET HEAD POST" "id:911100,phase:1,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule REQUEST_HEADERS:User-Agent "@contains scanner" "id:913100,phase:1,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule ARGS|REQUEST_COOKIES|REQUEST_HEADERS:X-Note "@contains union select" "id:942190,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule ARGS "@contains always true" "id:942100,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule ARGS "@contains ' or '" "id:942101,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule ARGS_GET|ARGS_POST "@contains three rules" "id:942110,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule ARGS "@contains three rules" "id:942120,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule REQUEST_BASENAME "@streq backup.sql" "id:930130,phase:2,pass,log,severity:CRITICAL,setvar:tx.score=+5"
SecRule TX:score "@ge 5" "id:949110,phase:2,deny,status:403,log"
SecRule REQUEST_METHOD "!@rx ^(?:GET|HEAD|POST)$" "id:100001,phase:1,deny,status:405,log"
SecRule ARGS "@contains three rules" "id:100004,phase:2,deny,status:403,log"
SecRule REQUEST_URI "@contains in the uri" "id:100005,phase:2,deny,status:403,log"
SecRule ARGS "@contains both" "id:100006,phase:2,deny,status:403,log"
SecRule REQUEST_URI "@contains both" "id:100007,phase:2,deny,status:403,log"
SecRule ARGS:flag "@streq 1" "id:100778,phase:2,pass,nolog,setvar:tx.flag=1"
SecRule TX:flag "@eq 1" "id:100779,phase:2,deny,status:403,log"
`

func buildForTest(t *testing.T, builds *int) Build {
	t.Helper()
	oldRules, oldCRS, oldMode := config.RulesFile, config.CRSEnable, config.WAFEngineMode
	config.RulesFile, config.CRSEnable, config.WAFEngineMode = config.DefaultBaseRuleAssetPath, false, waf.EngineModeCoraza
	setRules(rulesForTest)
	t.Cleanup(func() {
		config.RulesFile, config.CRSEnable, config.WAFEngineMode = oldRules, oldCRS, oldMode
		waf.SetRuleAssetProvider(nil)
	})
	return func(targets []Target) (waf.Engine, error) {
		if builds != nil {
			*builds++
		}
		exclusions := waf.RuleExclusions{}
		if len(targets) > 0 {
			var actions []string
			for _, target := range targets {
				actions = append(actions, fmt.Sprintf("ctl:ruleRemoveTargetById=%d;%s", target.RuleID, target.Variable))
			}
			exclusions.First = `SecRule REQUEST_URI "@beginsWith /form" "id:190001,phase:1,pass,nolog,` + strings.Join(actions, ",") + "\"\n"
		}
		return waf.NewTrialEngine(exclusions)
	}
}

func setRules(rules string) {
	waf.SetRuleAssetProvider(func() (waf.RuleAssetBundle, bool, error) {
		return waf.RuleAssetBundle{Assets: []waf.RuleAsset{{Path: config.DefaultBaseRuleAssetPath, Raw: []byte(rules)}}}, true, nil
	})
}

func TestRun(t *testing.T) {
	event := func(method, query, variable string, ruleID int, value string) Event {
		return Event{Method: method, Host: "a.example", Path: "/form", Query: query, Value: value, Target: Target{RuleID: ruleID, Variable: variable}}
	}
	for _, tc := range []struct {
		name     string
		event    Event
		status   string
		excluded string
		blocked  string
		allowed  []string
	}{
		{"query argument", event("GET", "q=[redacted]", "ARGS:q", 942190, "union select committee"), StatusPasses, "942190 ARGS:q", "", []string{"SQL injection: UNION SELECT"}},
		{"form argument", event("POST", "", "ARGS:search-word", 942190, "union select committee"), StatusPasses, "942190 ARGS:search-word", "", []string{"SQL injection: UNION SELECT"}},
		{"query argument of a POST request", event("POST", "a+b=[redacted]", "ARGS:a b", 942190, "union select x"), StatusPasses, "942190 ARGS:a b", "", []string{"SQL injection: UNION SELECT"}},
		{"cookie", event("GET", "", "REQUEST_COOKIES:pref", 942190, "union select committee"), StatusPasses, "942190 REQUEST_COOKIES:pref", "", []string{"SQL injection: UNION SELECT"}},
		{"header", event("GET", "", "REQUEST_HEADERS:X-Note", 942190, "union select committee"), StatusPasses, "942190 REQUEST_HEADERS:X-Note", "", []string{"SQL injection: UNION SELECT"}},
		{"no attack gets through", event("GET", "", "ARGS:q", 942100, "always true"), StatusPasses, "942100 ARGS:q", "", nil},
		{"further rules on the same argument", event("GET", "", "ARGS_GET:q", 942110, "three rules"), StatusPasses, "942110 ARGS_GET:q, 942120 ARGS:q, 100004 ARGS:q", "", nil},
		{"another variable blocks too", event("GET", "", "ARGS:q", 100006, "both"), StatusStillBlocked, "100006 ARGS:q", "100007 REQUEST_URI", nil},
		{"request target", event("GET", "", "REQUEST_URI", 100005, "/form?x=in the uri"), StatusPasses, "100005 REQUEST_URI", "", nil},
		{"request header phase", event("GET", "", "REQUEST_HEADERS:User-Agent", 913100, "scanner"), StatusPasses, "913100 REQUEST_HEADERS:User-Agent", "", nil},
		{"method, two rules", event("PROPFIND", "", "REQUEST_METHOD", 911100, "PROPFIND"), StatusPasses, "911100 REQUEST_METHOD, 100001 REQUEST_METHOD", "", nil},
		{"method that cannot be sent", event("GET", "", "REQUEST_METHOD", 911100, "A B"), StatusUnavailable, "911100 REQUEST_METHOD", "", nil},
		{"value that is not blocked", event("GET", "", "ARGS:q", 942190, "[redacted]"), StatusNotReproduced, "942190 ARGS:q", "", nil},
		{"blocked by another rule only", event("GET", "", "ARGS:q", 942999, "union select x"), StatusNotReproduced, "942999 ARGS:q", "", nil},
		{"variable that cannot be placed", event("GET", "", "TX:flag", 100779, "1"), StatusUnavailable, "100779 TX:flag", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Run(tc.event, buildForTest(t, nil))
			if err != nil {
				t.Fatal(err)
			}
			var excluded []string
			for _, target := range got.Targets {
				excluded = append(excluded, fmt.Sprintf("%d %s", target.RuleID, target.Variable))
			}
			blocked := ""
			if got.BlockedBy != nil {
				blocked = fmt.Sprintf("%d %s", got.BlockedBy.RuleID, got.BlockedBy.Variable)
			}
			attacksTried := (got.Status == StatusPasses || got.Status == StatusStillBlocked) && strings.Contains(tc.event.Target.Variable, ":")
			if got.AttacksTried != attacksTried {
				t.Errorf("attacks_tried=%v", got.AttacksTried)
			}
			if got.Status != tc.status || strings.Join(excluded, ", ") != tc.excluded || blocked != tc.blocked || !reflect.DeepEqual(got.NewlyAllowed, tc.allowed) {
				t.Fatalf("status=%s excluded=%q blocked=%q allowed=%q", got.Status, strings.Join(excluded, ", "), blocked, got.NewlyAllowed)
			}
		})
	}
}

func TestRunStopsAtTheLimit(t *testing.T) {
	// Every round names a new rule.
	builds := 0
	got, err := Run(Event{Method: "GET", Path: "/", Value: "x", Target: Target{RuleID: 1, Variable: "ARGS:q"}}, func(targets []Target) (waf.Engine, error) {
		builds++
		return blockingEngine{ruleID: len(targets) + 1}, nil
	})
	if err != nil || got.Status != StatusStillBlocked || len(got.Targets) != MaxTargets || builds != MaxTargets+1 {
		t.Fatalf("result=%+v builds=%d err=%v", got, builds, err)
	}
	if _, err := Run(Event{Path: "/", Target: Target{RuleID: 1, Variable: "ARGS:q"}}, func([]Target) (waf.Engine, error) { return nil, errors.New("no rules") }); err == nil || errors.Is(err, ErrExclusionRejected) {
		t.Fatalf("current rules that do not load: err=%v", err)
	}
	if _, err := Run(Event{Path: "/", Target: Target{RuleID: 1, Variable: "ARGS:q"}}, func(targets []Target) (waf.Engine, error) {
		if len(targets) > 0 {
			return nil, errors.New("duplicated rule id")
		}
		return blockingEngine{ruleID: 1}, nil
	}); !errors.Is(err, ErrExclusionRejected) {
		t.Fatalf("an exclusion that does not load: err=%v", err)
	}
}

type blockingEngine struct{ ruleID int }

func (blockingEngine) Name() string { return "test" }

func (e blockingEngine) InspectRequest(*http.Request) (waf.Decision, error) {
	return waf.Decision{
		Interruption: &waf.Interruption{RuleID: e.ruleID, Status: 403},
		Matches:      []waf.Match{{RuleID: e.ruleID, MatchedData: []waf.MatchData{{Variable: "ARGS", Key: "q", Value: "x"}}}},
	}, nil
}

// The operator can switch on an audit log in the rules. A trial is no traffic.
func TestTrialEngineWritesNoAuditLog(t *testing.T) {
	buildForTest(t, nil) // sets the rule source
	logFile := filepath.Join(t.TempDir(), "audit.log")
	setRules(rulesForTest + "SecAuditEngine On\nSecAuditLogType Serial\nSecAuditLogParts ABCFHZ\nSecAuditLog " + logFile + "\n")
	engine, err := waf.NewTrialEngine(waf.RuleExclusions{})
	if err != nil {
		t.Fatal(err)
	}
	request := newRequest(Event{Method: "GET", Host: "a.example", Path: "/"}, "q=union+select+x")
	if decision, err := engine.InspectRequest(request); err != nil || decision.Interruption == nil {
		t.Fatalf("decision=%+v err=%v", decision, err)
	}
	if raw, err := os.ReadFile(logFile); err == nil && len(raw) > 0 {
		t.Fatalf("audit log: %s", raw)
	}
}

func TestEscapeQuery(t *testing.T) {
	if got, want := escapeQuery("q=<b> \"é\"&x=1+2%"), "q=%3Cb%3E%20%22%C3%A9%22&x=1+2%"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
