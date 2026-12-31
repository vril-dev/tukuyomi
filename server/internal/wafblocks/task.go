package wafblocks

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"

	"tukuyomi/internal/fptunercheck"
	"tukuyomi/internal/wafexclusion"
)

const (
	// ActionPropose asks the Gateway for a proposal for a group, ActionApply to apply one
	// that an operator of Center approved.
	ActionPropose = "propose"
	ActionApply   = "apply"

	OutcomeProposed   = "proposed"
	OutcomeNoProposal = "no_proposal"
	OutcomeApplied    = "applied"
	OutcomeFailed     = "failed"

	maxActorBytes   = 191
	maxTitleBytes   = 256
	maxSummaryBytes = 1024
	maxErrorBytes   = 1024
	maxAttackNames  = 32

	// TaskWait is how long Center waits for the Gateway before it drops a task.
	TaskWait = 15 * time.Minute
)

var (
	taskIDAllowed   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	ruleHashAllowed = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Task is what Center wants the Gateway to do next. Center repeats it with every status
// until it has the result.
type Task struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	// Actor is the user of Center who started or approved it.
	Actor string `json:"actor"`
	// GroupID is set for ActionPropose.
	GroupID string `json:"group_id,omitempty"`
	// RuleHash is set for ActionApply. It names the text that the operator approved: the
	// Gateway applies only a text of its own, never one that it received.
	RuleHash string `json:"rule_hash,omitempty"`
	// ExpiresAt is the expiry of the exclusion, zero for none.
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

func TaskIDAllowed(id string) bool { return taskIDAllowed.MatchString(id) }

func (t Task) Validate() error {
	if !TaskIDAllowed(t.ID) || t.Actor == "" || clamp(t.Actor, maxActorBytes) != t.Actor {
		return errors.New("the task is not valid")
	}
	switch t.Action {
	case ActionPropose:
		if !groupIDAllowed.MatchString(t.GroupID) {
			return errors.New("the group of the task is not valid")
		}
	case ActionApply:
		if !ruleHashAllowed.MatchString(t.RuleHash) {
			return errors.New("the rule of the task is not valid")
		}
	default:
		return fmt.Errorf("the action %.20q is not known", t.Action)
	}
	return nil
}

// RuleHash stands for a rule text in an approval.
func RuleHash(ruleText string) string {
	sum := sha256.Sum256([]byte(ruleText))
	return hex.EncodeToString(sum[:])
}

// Result is the answer of the Gateway to a task.
type Result struct {
	SchemaVersion int    `json:"schema_version"`
	TaskID        string `json:"task_id"`
	Action        string `json:"action"`
	Outcome       string `json:"outcome"`
	Error         string `json:"error,omitempty"`

	// Of a proposal. The rule texts hold the path as it was observed, because the operator
	// has to see what an approval covers.
	RuleLine        string               `json:"rule_line,omitempty"`
	RuleLineSubtree string               `json:"rule_line_subtree,omitempty"`
	Title           string               `json:"title,omitempty"`
	Summary         string               `json:"summary,omitempty"`
	Reason          string               `json:"reason,omitempty"`
	Confidence      float64              `json:"confidence,omitempty"`
	Provider        string               `json:"provider,omitempty"`
	Model           string               `json:"model,omitempty"`
	Check           *fptunercheck.Result `json:"check,omitempty"`
	// KeptUntil is the time until which the Gateway keeps the proposal.
	KeptUntil time.Time `json:"kept_until,omitzero"`

	// Of an applied exclusion.
	ExclusionID int  `json:"exclusion_id,omitempty"`
	Duplicate   bool `json:"duplicate,omitempty"`
}

// RuleText returns the text for the scope that the operator chose.
func (r Result) RuleText(pathMatch string) (string, bool) {
	switch {
	case r.Outcome != OutcomeProposed:
		return "", false
	case pathMatch == wafexclusion.PathExact:
		return r.RuleLine, true
	case pathMatch == wafexclusion.PathSubtree && r.RuleLineSubtree != "":
		return r.RuleLineSubtree, true
	default:
		return "", false
	}
}

// Marshal returns the text of the result, with long texts of a provider cut.
func (r Result) Marshal() ([]byte, error) {
	r = r.clamp()
	r.Check = clampCheck(r.Check)
	r.SchemaVersion = SchemaVersion
	if err := r.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

func (r Result) clamp() Result {
	r.Error = clamp(r.Error, maxErrorBytes)
	r.Title = clamp(r.Title, maxTitleBytes)
	r.Summary = clamp(r.Summary, maxSummaryBytes)
	r.Reason = clamp(r.Reason, wafexclusion.MaxReasonBytes)
	r.Provider = clamp(r.Provider, maxHostBytes)
	r.Model = clamp(r.Model, maxHostBytes)
	return r
}

// clampCheck cuts the names of variables: the client chose them, so they can have any
// length.
func clampCheck(check *fptunercheck.Result) *fptunercheck.Result {
	if check == nil {
		return nil
	}
	out := *check
	out.Targets = slices.Clone(check.Targets)
	for i := range out.Targets {
		out.Targets[i].Variable = clamp(out.Targets[i].Variable, maxVariableBytes)
	}
	if check.BlockedBy != nil {
		blockedBy := *check.BlockedBy
		blockedBy.Variable = clamp(blockedBy.Variable, maxVariableBytes)
		out.BlockedBy = &blockedBy
	}
	return &out
}

// ParseResult reads and checks the text of a result that was received.
func ParseResult(raw []byte) (Result, error) {
	if len(raw) > MaxReportBytes {
		return Result{}, fmt.Errorf("the result exceeds %d KiB", MaxReportBytes>>10)
	}
	var result Result
	if err := json.Unmarshal(raw, &result); err != nil {
		return Result{}, errors.New("the result cannot be read")
	}
	if err := result.validate(); err != nil {
		return Result{}, err
	}
	return result, nil
}

func (r Result) validate() error {
	if r.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version %d is not known", r.SchemaVersion)
	}
	if !TaskIDAllowed(r.TaskID) {
		return errors.New("the task of the result is not valid")
	}
	outcomes := map[string][]string{
		ActionPropose: {OutcomeProposed, OutcomeNoProposal, OutcomeFailed},
		ActionApply:   {OutcomeApplied, OutcomeFailed},
	}
	if !slices.Contains(outcomes[r.Action], r.Outcome) {
		return errors.New("the outcome of the result is not valid")
	}
	if (r.Outcome == OutcomeFailed) != (r.Error != "") {
		return errors.New("a failed result, and only that, needs an error")
	}
	if r.clamp() != r {
		return errors.New("a text of the result is too long")
	}
	if r.Outcome == OutcomeApplied && r.ExclusionID <= 0 {
		return errors.New("the ID of the exclusion is missing")
	}
	if err := checkResultIsPlain(r.Check); err != nil {
		return err
	}
	return r.validateRules()
}

// validateRules keeps a text from an operator that is no exclusion or not what its scope
// says.
func (r Result) validateRules() error {
	if r.Outcome != OutcomeProposed {
		if r.RuleLine != "" || r.RuleLineSubtree != "" {
			return errors.New("only a proposal has a rule")
		}
		return nil
	}
	exact, err := wafexclusion.ParseRuleText(r.RuleLine)
	if err != nil || exact.PathMatch != wafexclusion.PathExact || exact.RuleText() != r.RuleLine {
		return errors.New("the rule of the proposal is not valid")
	}
	subtree := exact
	subtree.PathMatch = wafexclusion.PathSubtree
	if r.RuleLineSubtree != "" && r.RuleLineSubtree != subtree.RuleText() {
		return errors.New("the second rule of the proposal is not the first one with a wider path")
	}
	return nil
}

func checkResultIsPlain(check *fptunercheck.Result) error {
	if check == nil {
		return nil
	}
	targets := slices.Clone(check.Targets)
	if check.BlockedBy != nil {
		targets = append(targets, *check.BlockedBy)
	}
	texts := slices.Clone(check.NewlyAllowed)
	for _, target := range targets {
		texts = append(texts, target.Variable)
	}
	statuses := []string{fptunercheck.StatusPasses, fptunercheck.StatusStillBlocked, fptunercheck.StatusNotReproduced, fptunercheck.StatusUnavailable}
	if !slices.Contains(statuses, check.Status) || len(check.Targets) == 0 || len(targets) > fptunercheck.MaxTargets+1 || len(check.NewlyAllowed) > maxAttackNames ||
		slices.ContainsFunc(texts, func(text string) bool { return len(text) > maxVariableBytes || !utf8.ValidString(text) }) {
		return errors.New("the check of the result is not valid")
	}
	return nil
}
