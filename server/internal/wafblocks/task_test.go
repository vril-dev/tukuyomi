package wafblocks

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"tukuyomi/internal/fptunercheck"
	"tukuyomi/internal/wafexclusion"
)

const testTaskID = "0123456789abcdef0123456789abcdef"

func ruleText(path, match string) string {
	return wafexclusion.Exclusion{Origin: wafexclusion.OriginLocal, Host: "a.example", Scheme: "https", Path: path, PathMatch: match, Targets: []wafexclusion.Target{{RuleID: 942100, Variable: "ARGS:q"}}}.RuleText()
}

func proposal(change func(*Result)) Result {
	r := Result{
		TaskID: testTaskID, Action: ActionPropose, Outcome: OutcomeProposed, Title: "t", Reason: "r", KeptUntil: start,
		RuleLine: ruleText("/a", wafexclusion.PathExact), RuleLineSubtree: ruleText("/a", wafexclusion.PathSubtree),
		Check: &fptunercheck.Result{Status: fptunercheck.StatusPasses, Targets: []fptunercheck.Target{{RuleID: 942100, Variable: "ARGS:q"}}},
	}
	if change != nil {
		change(&r)
	}
	return r
}

func TestResultIsReadBack(t *testing.T) {
	want := proposal(nil)
	raw, err := want.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want.SchemaVersion = SchemaVersion
	got, err := ParseResult(raw)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v %v\nwant %+v", got, err, want)
	}
	for match, text := range map[string]string{wafexclusion.PathExact: want.RuleLine, wafexclusion.PathSubtree: want.RuleLineSubtree, wafexclusion.PathPrefix: "", "": ""} {
		if got, ok := got.RuleText(match); got != text || ok != (text != "") {
			t.Errorf("%q: %q %v", match, got, ok)
		}
	}

	long := proposal(func(r *Result) {
		r.Title, r.Summary, r.Reason, r.Model = strings.Repeat("あ", 5000), strings.Repeat("s", 5000), strings.Repeat("r", 5000), strings.Repeat("\xff", 5000)
	})
	if raw, err = long.Marshal(); err != nil {
		t.Fatal(err)
	}
	if got, err := ParseResult(raw); err != nil || len(got.Title) > maxTitleBytes || got.Title == "" || len(raw) > MaxReportBytes {
		t.Errorf("long texts: %d bytes, %v", len(raw), err)
	}
}

func TestResultRefuses(t *testing.T) {
	for name, change := range map[string]func(*Result){
		"task ID":                func(r *Result) { r.TaskID = "x" },
		"action":                 func(r *Result) { r.Action = "delete" },
		"outcome of an apply":    func(r *Result) { r.Outcome = OutcomeApplied },
		"failed without a text":  func(r *Result) { r.Outcome, r.RuleLine, r.RuleLineSubtree = OutcomeFailed, "", "" },
		"error of a success":     func(r *Result) { r.Error = "x" },
		"no rule":                func(r *Result) { r.RuleLine = "" },
		"another directive":      func(r *Result) { r.RuleLine = "SecRuleEngine Off" },
		"more than the rule":     func(r *Result) { r.RuleLine += "\nSecRuleEngine Off" },
		"space around the rule":  func(r *Result) { r.RuleLine += "\n" },
		"wide rule as the exact": func(r *Result) { r.RuleLine = r.RuleLineSubtree },
		"old form":               func(r *Result) { r.RuleLine = ruleText("/a", wafexclusion.PathPrefix) },
		"subtree of another":     func(r *Result) { r.RuleLineSubtree = ruleText("/", wafexclusion.PathSubtree) },
		"rule of a no_proposal":  func(r *Result) { r.Outcome = OutcomeNoProposal },
		"long check":             func(r *Result) { r.Check.NewlyAllowed = make([]string, maxAttackNames+1) },
		"unknown check":          func(r *Result) { r.Check.Status = "fine" },
		"check without a rule":   func(r *Result) { r.Check.Targets = nil },
	} {
		if _, err := proposal(change).Marshal(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := (Result{TaskID: testTaskID, Action: ActionApply, Outcome: OutcomeApplied}).Marshal(); err == nil {
		t.Error("applied without an ID: accepted")
	}
	for _, raw := range []string{"", "[]", "{}", `{"schema_version":2}`, strings.Repeat(" ", MaxReportBytes+1)} {
		if _, err := ParseResult([]byte(raw)); err == nil {
			t.Errorf("%.40q: accepted", raw)
		}
	}
	raw, err := proposal(nil).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResult([]byte(strings.Replace(string(raw), `"title":"t"`, `"title":"`+strings.Repeat("t", maxTitleBytes+1)+`"`, 1))); err == nil {
		t.Error("a long title was accepted")
	}

	// The client chose the name, so a long one must not keep the result from Center.
	long := proposal(func(r *Result) {
		r.Check.Targets[0].Variable = strings.Repeat("a", 300)
		r.Check.BlockedBy = &fptunercheck.Target{RuleID: 1, Variable: "ARGS:\xff" + strings.Repeat("b", 300)}
	})
	if raw, err = long.Marshal(); err != nil {
		t.Fatal(err)
	}
	if got, err := ParseResult(raw); err != nil || len(got.Check.Targets[0].Variable) != maxVariableBytes || len(got.Check.BlockedBy.Variable) != maxVariableBytes {
		t.Errorf("long variables: %+v %v", got.Check, err)
	}
	if len(long.Check.Targets[0].Variable) != 300 {
		t.Error("Marshal changed the result of the caller")
	}
	if _, err := ParseResult([]byte(strings.Replace(string(raw), strings.Repeat("a", maxVariableBytes), strings.Repeat("a", maxVariableBytes+1), 1))); err == nil {
		t.Error("a long variable was accepted")
	}
}

func TestTaskValidate(t *testing.T) {
	propose := Task{ID: testTaskID, Action: ActionPropose, Actor: "alice", GroupID: testTaskID}
	apply := Task{ID: testTaskID, Action: ActionApply, Actor: "alice", RuleHash: RuleHash("x"), ExpiresAt: start.Add(time.Hour)}
	for _, task := range []Task{propose, apply} {
		if err := task.Validate(); err != nil {
			t.Errorf("%+v: %v", task, err)
		}
	}
	for name, change := range map[string]func(propose, apply *Task){
		"ID":     func(p, a *Task) { p.ID, a.ID = "../x", "" },
		"actor":  func(p, a *Task) { p.Actor, a.Actor = "", strings.Repeat("a", 192) },
		"action": func(p, a *Task) { p.Action, a.Action = "", "delete" },
		"object": func(p, a *Task) { p.GroupID, a.RuleHash = "", "x" },
	} {
		p, a := propose, apply
		change(&p, &a)
		if p.Validate() == nil || a.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
