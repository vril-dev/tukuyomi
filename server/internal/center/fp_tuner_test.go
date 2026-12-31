package center

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
	"tukuyomi/internal/wafblocks"
	"tukuyomi/internal/wafexclusion"
)

// newFPTunerGateway sends its blocks to Center, and answer stands for the AI provider.
func newFPTunerGateway(t *testing.T, answer func(w http.ResponseWriter, body string)) *wafExclusionGateway {
	t.Helper()
	g := newWAFBlockGateway(t, true)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		answer(w, string(body))
	}))
	t.Cleanup(provider.Close)
	name, endpoint, model, timeout, ttl, approval := config.FPTunerProvider, config.FPTunerEndpoint, config.FPTunerModel, config.FPTunerTimeout, config.FPTunerApprovalTTL, config.FPTunerRequireApproval
	t.Cleanup(func() {
		config.FPTunerProvider, config.FPTunerEndpoint, config.FPTunerModel, config.FPTunerTimeout, config.FPTunerApprovalTTL, config.FPTunerRequireApproval = name, endpoint, model, timeout, ttl, approval
	})
	// Without an approval on the Gateway, Center still asks for one.
	config.FPTunerProvider, config.FPTunerEndpoint, config.FPTunerModel, config.FPTunerTimeout, config.FPTunerApprovalTTL, config.FPTunerRequireApproval = config.FPTunerProviderHTTP, provider.URL, "test-model", 5*time.Second, 10*time.Minute, false
	return g
}

func justifies(w http.ResponseWriter, _ string) {
	_, _ = io.WriteString(w, `{"decision":"proposal","title":"t","summary":"s","reason":"ordinary text","confidence":0.9}`)
}

func (g *wafExclusionGateway) task() *FPTunerTask {
	g.t.Helper()
	task, err := LoadFPTunerTask(context.Background(), "gateway-a")
	if err != nil {
		g.t.Fatal(err)
	}
	return task
}

// propose starts a task for the newest block and waits for the proposal.
func (g *wafExclusionGateway) propose() *FPTunerTask {
	g.t.Helper()
	started, err := StartFPTunerTask(context.Background(), "gateway-a", g.blockView().Groups[0].ID, "alice")
	if err != nil {
		g.t.Fatal(err)
	}
	for range 200 {
		g.refresh()
		if task := g.task(); task.State != FPTunerTaskProposing {
			if task.ID != started.ID || task.RequestedBy != "alice" {
				g.t.Fatalf("task: %+v", task)
			}
			return task
		}
		time.Sleep(25 * time.Millisecond)
	}
	g.t.Fatal("no answer of the Gateway")
	return nil
}

func (g *wafExclusionGateway) editTask(old, new string) {
	g.t.Helper()
	if err := withCenterDB(context.Background(), func(db *sql.DB, driver string) error {
		_, err := db.ExecContext(context.Background(), `UPDATE config_blobs SET raw_text = REPLACE(raw_text, `+placeholder(driver, 1)+`, `+placeholder(driver, 2)+`) WHERE config_key = `+placeholder(driver, 3), old, new, fpTunerTaskKey("gateway-a"))
		return err
	}); err != nil {
		g.t.Fatal(err)
	}
}

func TestCenterApprovesAProposalOfTheGateway(t *testing.T) {
	ctx := context.Background()
	sent := ""
	g := newFPTunerGateway(t, func(w http.ResponseWriter, body string) { sent = body; justifies(w, body) })
	g.logBlock("/users/taro@example.com", "attack")
	g.refresh()
	if !g.blocks("/users/taro@example.com", "") {
		t.Fatal("the WAF does not block the request")
	}
	task := g.propose()
	p := task.Proposal
	if task.State != FPTunerTaskProposed || p == nil || p.Reason != "ordinary text" || p.Model != "test-model" || p.Check == nil || p.KeptUntil.IsZero() {
		t.Fatalf("task: %+v proposal: %+v", task, p)
	}
	if !strings.Contains(p.RuleLine, `"@streq /users/taro@example.com"`) || task.Group.Path != "/users/[redacted-email]" || strings.Contains(sent, "taro@") {
		t.Errorf("rule %s, group %+v, sent %s", p.RuleLine, task.Group, sent)
	}
	if len(g.exclusions()) != 0 {
		t.Fatal("applied without an approval")
	}

	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if _, err := ApproveFPTunerTask(ctx, "gateway-a", task.ID, wafexclusion.PathSubtree, expiry, "bob"); err != nil {
		t.Fatal(err)
	}
	// Center does not get the first result. The Gateway sends it again and applies nothing
	// twice.
	lost := 0
	g.answer = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/v1/fp-tuner-result-upload" || lost > 0 {
			return false
		}
		lost++
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	g.refresh()
	if task := g.task(); lost != 1 || task.State != FPTunerTaskApplying || len(g.exclusions()) != 1 {
		t.Fatalf("lost %d, task: %+v exclusions: %+v", lost, task, g.exclusions())
	}
	g.refresh()
	exclusions := g.exclusions()
	if task = g.task(); task.State != FPTunerTaskApplied || len(exclusions) != 1 || task.ExclusionID != exclusions[0].ID || task.Duplicate {
		t.Fatalf("task: %+v exclusions: %+v", task, exclusions)
	}
	e := exclusions[0]
	if e.Origin != wafexclusion.OriginLocal || e.PathMatch != wafexclusion.PathSubtree || !e.ExpiresAt.Equal(expiry) || e.CreatedBy != "center:bob" || e.ProposalID != "center-"+task.ID || e.Reason != "ordinary text" || e.Model != "test-model" {
		t.Errorf("exclusion: %+v", e)
	}
	if g.blocks("/users/taro@example.com/x", "") || !g.blocks("/other", "") {
		t.Error("the exclusion covers the wrong paths")
	}
	// The snapshot of the same refresh shows it, so that it can be taken over.
	if reported, _, err := ReportedWAFExclusions(ctx, "gateway-a"); err != nil || len(reported) != 1 {
		t.Errorf("reported: %+v %v", reported, err)
	}
	if next, err := FPTunerTaskForDevice(ctx, "gateway-a"); err != nil || next != nil {
		t.Errorf("a task that is done is handed out: %+v %v", next, err)
	}
	raw, err := os.ReadFile(config.FPTunerAuditFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"event":"fp_tuner_propose"`, `"actor":"center:alice"`, `"event":"fp_tuner_apply_success"`, `"actor":"center:bob"`, `"center_task":"` + task.ID + `"`, `"path_match":"subtree"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("audit log has no %s: %s", want, raw)
		}
	}
	if n := strings.Count(string(raw), `"event":"fp_tuner_apply_success"`); n != 1 {
		t.Errorf("%d audit entries for one approval", n)
	}
}

func TestGatewayAppliesOnlyItsOwnProposal(t *testing.T) {
	ctx := context.Background()
	g := newFPTunerGateway(t, justifies)
	g.logBlock("/search", "attack")
	g.refresh()
	for name, change := range map[string]func(task *FPTunerTask){
		"another rule": func(task *FPTunerTask) { g.editTask(task.Approval.RuleHash, wafblocks.RuleHash("SecRuleEngine Off")) },
		"another task": func(task *FPTunerTask) { g.editTask(task.ID, strings.Repeat("a", 32)) },
	} {
		task := g.propose()
		task, err := ApproveFPTunerTask(ctx, "gateway-a", task.ID, wafexclusion.PathExact, time.Time{}, "bob")
		if err != nil {
			t.Fatal(err)
		}
		change(task)
		g.refresh()
		if task := g.task(); task.State != FPTunerTaskFailed || task.Error == "" || len(g.exclusions()) != 0 {
			t.Errorf("%s: %+v %+v", name, task, g.exclusions())
		}
	}
}

// The operator has the whole time that is shown. The Gateway takes the approval with a later
// status.
func TestApprovalInTheLastMomentIsApplied(t *testing.T) {
	g := newFPTunerGateway(t, justifies)
	config.FPTunerApprovalTTL = 3 * time.Second
	g.logBlock("/search", "attack")
	g.refresh()
	task := g.propose()
	if _, err := ApproveFPTunerTask(context.Background(), "gateway-a", task.ID, wafexclusion.PathExact, time.Time{}, "bob"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(task.Proposal.KeptUntil) + 1100*time.Millisecond)
	g.refresh()
	if task := g.task(); task.State != FPTunerTaskApplied {
		t.Errorf("task: %+v", task)
	}
}

// A name that the client chose must not keep the answer from Center.
func TestLongNameOfAVariableReachesCenter(t *testing.T) {
	g := newFPTunerGateway(t, justifies)
	name := strings.Repeat("n", 300)
	raw, _ := json.Marshal(map[string]any{
		"ts": "2026-12-31T03:00:00Z", "event": "waf_block", "method": "GET", "original_scheme": "https", "original_host": "shop.example.com", "path": "/search",
		"original_query": name + "=blocked", "rule_id": 942100, "matched_variable": "QUERY_STRING", "matched_value": name + "=blocked",
	})
	if err := os.WriteFile(config.LogFile, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	task := g.propose()
	if task.Proposal == nil || task.Proposal.Check == nil || task.Proposal.Check.BlockedBy == nil || len(task.Proposal.Check.BlockedBy.Variable) > 255 {
		t.Errorf("task: %+v %+v", task, task.Proposal)
	}
}

func TestOnlyOneOfTwoOperatorsWins(t *testing.T) {
	ctx := context.Background()
	g := newFPTunerGateway(t, justifies)
	g.logBlock("/search", "attack")
	g.refresh()
	group := g.blockView().Groups[0].ID
	atOnce := func(what string, do func() error) {
		t.Helper()
		errs := make(chan error, 8)
		for range cap(errs) {
			go func() { errs <- do() }()
		}
		won := 0
		for range cap(errs) {
			switch err := <-errs; {
			case err == nil:
				won++
			case !errors.Is(err, ErrFPTunerTaskConflict):
				t.Errorf("%s: %v", what, err)
			}
		}
		if won != 1 {
			t.Errorf("%s: %d of %d succeeded", what, won, cap(errs))
		}
	}
	atOnce("start", func() error { _, err := StartFPTunerTask(ctx, "gateway-a", group, "alice"); return err })
	id := g.task().ID
	atOnce("dismiss", func() error { return DismissFPTunerTask(ctx, "gateway-a", id) })
	id = g.propose().ID
	atOnce("approve", func() error {
		_, err := ApproveFPTunerTask(ctx, "gateway-a", id, wafexclusion.PathExact, time.Time{}, "bob")
		return err
	})
}

func TestFPTunerTaskIsNotWrittenOverALaterOne(t *testing.T) {
	ctx := context.Background()
	g := newFPTunerGateway(t, justifies)
	g.logBlock("/search", "attack")
	g.refresh()
	task := g.propose()
	for name, next := range map[string]*FPTunerTask{"change": {ID: strings.Repeat("e", 32)}, "removal": nil} {
		err := withCenterDB(ctx, func(db *sql.DB, driver string) error {
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			defer tx.Rollback()
			if err := writeFPTunerTaskTx(ctx, tx, driver, "gateway-a", "the etag of an earlier one", next); err != nil {
				return err
			}
			return tx.Commit()
		})
		if !errors.Is(err, ErrFPTunerTaskConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if now := g.task(); now == nil || now.ID != task.ID {
		t.Errorf("task: %+v", now)
	}
}

func TestFPTunerTaskWithoutAProposal(t *testing.T) {
	g := newFPTunerGateway(t, func(w http.ResponseWriter, body string) {
		if strings.Contains(body, "/fails") {
			http.Error(w, "secret detail", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"decision":"no_proposal","reason":"an attack"}`)
	})
	g.logBlock("/search", "attack")
	g.refresh()
	if task := g.propose(); task.State != FPTunerTaskNoProposal || task.Proposal.Reason != "an attack" || task.Proposal.RuleLine != "" {
		t.Errorf("task: %+v %+v", task, task.Proposal)
	}
	g.logBlock("/fails", "attack")
	if err := RequestWAFBlocks(context.Background(), "gateway-a"); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	task := g.propose()
	if task.State != FPTunerTaskFailed || task.Error == "" || strings.Contains(task.Error, "secret detail") || strings.Contains(task.Error, config.FPTunerEndpoint) {
		t.Errorf("task: %+v", task)
	}
	// The log of the Gateway starts again before it gets the task.
	started, err := StartFPTunerTask(context.Background(), "gateway-a", g.blockView().Groups[0].ID, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := withCenterDB(context.Background(), func(db *sql.DB, _ string) error {
		_, err := db.ExecContext(context.Background(), `DELETE FROM waf_events`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		g.refresh()
		if task = g.task(); task.State != FPTunerTaskProposing {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if task.ID != started.ID || task.State != FPTunerTaskFailed || !strings.Contains(task.Error, "no longer among") {
		t.Errorf("task: %+v", task)
	}
}

func TestFPTunerTaskRefusesWhatDoesNotFit(t *testing.T) {
	ctx := context.Background()
	g := newFPTunerGateway(t, justifies)
	g.logBlock("/search", "attack")
	g.refresh()
	group := g.blockView().Groups[0].ID
	start := func() error { _, err := StartFPTunerTask(ctx, "gateway-a", group, "alice"); return err }
	approve := func(id, pathMatch string, expiry time.Time) error {
		_, err := ApproveFPTunerTask(ctx, "gateway-a", id, pathMatch, expiry, "bob")
		return err
	}
	want := func(what string, err, wanted error) {
		t.Helper()
		if !errors.Is(err, wanted) || wanted == nil && err != nil {
			t.Errorf("%s: %v, want %v", what, err, wanted)
		}
	}
	_, err := StartFPTunerTask(ctx, "gateway-a", strings.Repeat("0", 32), "alice")
	want("unknown group", err, ErrFPTunerTaskInvalid)
	_, err = StartFPTunerTask(ctx, "unknown", group, "alice")
	want("unknown device", err, ErrDeviceStatusNotFound)
	want("start", start(), nil)
	want("start while the Gateway works", start(), ErrFPTunerTaskConflict)
	want("approve without a proposal", approve(g.task().ID, wafexclusion.PathExact, time.Time{}), ErrFPTunerTaskConflict)
	want("dismiss another", DismissFPTunerTask(ctx, "gateway-a", strings.Repeat("0", 32)), ErrFPTunerTaskConflict)
	want("dismiss", DismissFPTunerTask(ctx, "gateway-a", g.task().ID), nil)
	if g.task() != nil {
		t.Error("the dismissed task is still there")
	}

	task := g.propose()
	want("another task", approve(strings.Repeat("0", 32), wafexclusion.PathExact, time.Time{}), ErrFPTunerTaskConflict)
	want("wide scope", approve(task.ID, wafexclusion.PathPrefix, time.Time{}), ErrFPTunerTaskInvalid)
	want("expiry in the past", approve(task.ID, wafexclusion.PathExact, time.Now().Add(-time.Minute)), ErrFPTunerTaskInvalid)
	result, err := wafblocks.Result{TaskID: task.ID, Action: wafblocks.ActionApply, Outcome: wafblocks.OutcomeApplied, ExclusionID: 1}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want("result nobody waits for", StoreFPTunerResult(ctx, "gateway-a", result), ErrFPTunerTaskConflict)
	want("no result", StoreFPTunerResult(ctx, "gateway-a", []byte("{}")), ErrFPTunerTaskInvalid)
	want("approve", approve(task.ID, wafexclusion.PathExact, time.Time{}), nil)
	want("approve twice", approve(task.ID, wafexclusion.PathExact, time.Time{}), ErrFPTunerTaskConflict)
	want("dismiss an approved one", DismissFPTunerTask(ctx, "gateway-a", task.ID), ErrFPTunerTaskConflict)
	want("start after the approval", start(), ErrFPTunerTaskConflict)

	// The Gateway did not come: the approval ends, and the operator can go on.
	old := FPTunerTask{State: FPTunerTaskApplying, Approval: &FPTunerApproval{ApprovedAtUnix: time.Now().Unix() - fpTunerTaskWaitSecs}}
	if !old.Overdue(time.Now()) || g.task().Overdue(time.Now()) {
		t.Error("Overdue is wrong")
	}
	stamp, _ := json.Marshal(g.task().Approval.ApprovedAtUnix)
	g.editTask(`"approved_at_unix":`+string(stamp), `"approved_at_unix":1`)
	if next, err := FPTunerTaskForDevice(ctx, "gateway-a"); err != nil || next != nil {
		t.Errorf("an old approval is handed out: %+v %v", next, err)
	}
	g.refresh()
	if len(g.exclusions()) != 0 {
		t.Error("an old approval was applied")
	}
	want("dismiss an old approval", DismissFPTunerTask(ctx, "gateway-a", task.ID), nil)

	task = g.propose()
	kept, _ := json.Marshal(task.Proposal.KeptUntil)
	g.editTask(string(kept), `"2020-01-01T00:00:00Z"`)
	want("proposal that is no longer kept", approve(task.ID, wafexclusion.PathExact, time.Time{}), ErrFPTunerTaskInvalid)

	// The Gateway is set to send nothing any more. It takes no approval either, although
	// the answer to that status still has it.
	want("dismiss", DismissFPTunerTask(ctx, "gateway-a", task.ID), nil)
	task = g.propose()
	want("approve before the setting is turned off", approve(task.ID, wafexclusion.PathExact, time.Time{}), nil)
	config.FPTunerCenterEnabled = false
	g.refresh()
	if g.task() != nil || len(g.exclusions()) != 0 {
		t.Errorf("after the setting was turned off: %+v %+v", g.task(), g.exclusions())
	}
	want("start without blocks", start(), ErrFPTunerTaskInvalid)
}

func TestFPTunerTaskNeedsABlockThatAnExclusionFits(t *testing.T) {
	ctx := context.Background()
	g := newFPTunerGateway(t, justifies)
	g.logBlock("/search", "attack")
	g.refresh()
	// A block of v1.8.1 or earlier names only the rule that adds up the score.
	if err := os.WriteFile(config.LogFile, []byte(`{"ts":"2026-12-31T03:00:00Z","event":"waf_block","method":"GET","original_host":"shop.example.com","path":"/score","rule_id":949110,"matched_variable":"TX:blocking_inbound_anomaly_score","matched_value":"5"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RequestWAFBlocks(ctx, "gateway-a"); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	i := slices.IndexFunc(g.blockView().Groups, func(group wafblocks.Group) bool { return group.Path == "/score" })
	if i < 0 {
		t.Fatalf("view: %+v", g.blockView())
	}
	if _, err := StartFPTunerTask(ctx, "gateway-a", g.blockView().Groups[i].ID, "alice"); !errors.Is(err, ErrFPTunerTaskInvalid) {
		t.Errorf("start: %v", err)
	}

	g.logBlock("/search", "again")
	if err := RequestWAFBlocks(ctx, "gateway-a"); err != nil {
		t.Fatal(err)
	}
	g.refresh()
	g.propose()
	if _, err := RevokeDeviceApproval(ctx, "gateway-a", "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := StartFPTunerTask(ctx, "gateway-a", g.blockView().Groups[0].ID, "alice"); !errors.Is(err, ErrFPTunerTaskInvalid) {
		t.Errorf("start for a revoked device: %v", err)
	}
	if _, err := ArchiveDeviceApproval(ctx, "gateway-a", "op"); err != nil {
		t.Fatal(err)
	}
	if err := withCenterDB(ctx, func(db *sql.DB, _ string) error {
		var n int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM config_blobs WHERE config_key LIKE 'center_fp_tuner_task%'`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Errorf("%d tasks are left after the archive", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCenterFPTunerAPI(t *testing.T) {
	g := newFPTunerGateway(t, justifies)
	g.logBlock("/search", "attack")
	g.refresh()
	r := gin.New()
	registerCenterFPTunerRoutes(r.Group(""))
	call := func(method, path, body string, want int) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(method, "/devices/"+path, strings.NewReader(body)))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != want {
			t.Fatalf("%s %s: %d %q, want %d", method, path, rec.Code, rec.Body.String(), want)
		}
		return out
	}
	if out := call(http.MethodGet, "gateway-a/fp-tuner", "", http.StatusOK); out["task"] != nil {
		t.Errorf("no task: %v", out)
	}
	call(http.MethodGet, "unknown/fp-tuner", "", http.StatusNotFound)
	call(http.MethodPost, "gateway-a/fp-tuner/propose", `{"group":"x"}`, http.StatusBadRequest)
	call(http.MethodPost, "gateway-a/fp-tuner/propose", `{"group_id":"x"}`, http.StatusUnprocessableEntity)
	task := g.propose()
	out := call(http.MethodGet, "gateway-a/fp-tuner", "", http.StatusOK)["task"].(map[string]any)
	if out["state"] != FPTunerTaskProposed || out["overdue"] != false || out["exclusion"].(map[string]any)["path"] != "/search" || out["proposal"].(map[string]any)["rule_line_subtree"] == "" {
		t.Errorf("view: %v", out)
	}
	call(http.MethodPost, "gateway-a/fp-tuner/approve", `{"task_id":"x","path_match":"exact"}`, http.StatusConflict)
	call(http.MethodPost, "gateway-a/fp-tuner/approve", `{"task_id":"`+task.ID+`","path_match":"prefix","expires_at":null}`, http.StatusUnprocessableEntity)
	if out := call(http.MethodPost, "gateway-a/fp-tuner/approve", `{"task_id":"`+task.ID+`","path_match":"exact"}`, http.StatusAccepted)["task"].(map[string]any); out["state"] != FPTunerTaskApplying {
		t.Errorf("approved: %v", out)
	}
	call(http.MethodPost, "gateway-a/fp-tuner/dismiss", `{"task_id":"`+task.ID+`"}`, http.StatusConflict)
	g.refresh()
	call(http.MethodPost, "gateway-a/fp-tuner/dismiss", `{"task_id":"`+task.ID+`"}`, http.StatusOK)
	if out := call(http.MethodGet, "gateway-a/fp-tuner", "", http.StatusOK); out["task"] != nil || len(g.exclusions()) != 1 {
		t.Errorf("dismissed: %v", out)
	}
}
