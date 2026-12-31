package handler

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/fptunercheck"
	"tukuyomi/internal/fptunerllm"
	"tukuyomi/internal/requestpath"
	"tukuyomi/internal/waf"
	"tukuyomi/internal/wafblocks"
	"tukuyomi/internal/wafexclusion"
	"tukuyomi/internal/wafmatch"
)

const (
	fpTunerLocalMode            = "local"
	fpTunerDefaultConfidence    = 0.82
	fpTunerMaxMatchedValueBytes = 512
	fpTunerMaxBodyBytes         = int64(1 * 1024 * 1024)
	fpTunerApprovalTokenBytes   = 24
	fpTunerMaxEvents            = 20
)

// fpTunerSecretName is the name of a field that holds a credential.
const fpTunerSecretName = `[\w-]*(?:token|api[_-]?key|password|passwd|passphrase|secret|session|credential)[\w-]*|(?:[\w-]*[_-])?(?:pass|pwd|key|auth|sid|jwt|otp|pin)`

var (
	fpTunerMaskBearerToken = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+`)
	fpTunerMaskJWT         = regexp.MustCompile(`\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b`)
	fpTunerMaskEmail       = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	fpTunerMaskIPv4        = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	fpTunerMaskSecretKV    = regexp.MustCompile(`(?i)\b(` + fpTunerSecretName + `)=([^&\s]+)`)
	// JSON, also when it is a string within JSON or was cut off.
	fpTunerMaskSecretJSON  = regexp.MustCompile(`(?i)(\\?["'](?:` + fpTunerSecretName + `)\\?["']\s*:\s*)(?:\\"[^"\\]*(?:\\"|$)|"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|[^\s,}\]]+)`)
	fpTunerMaskSecretXML   = regexp.MustCompile(`(?i)(<(?:` + fpTunerSecretName + `)(?:\s[^<>]*)?>)[^<]+`)
	fpTunerMaskSecretColon = regexp.MustCompile(`(?i)\b([\w-]*(?:token|api[_-]?key|password|passwd|passphrase|secret|credential)[\w-]*\s*:\s*)[^\s,;"']+`)
	fpTunerMaskURLUser     = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@`)
	fpTunerMaskBasicAuth   = regexp.MustCompile(`(?i)\bBasic\s+([A-Za-z0-9+/]{4,}={0,2})`)
	fpTunerMaskIPv6        = regexp.MustCompile(`\b[0-9A-Fa-f][0-9A-Fa-f:.]{3,}`)
	fpTunerMaskPhone       = regexp.MustCompile(`(?:\+\d{1,3}[ -]?|\b0)\d{1,4}[ -]\d{1,4}[ -]\d{3,4}\b|\b0\d{9,10}\b`)
	fpTunerMaskLongNumber  = regexp.MustCompile(`\b(?:\d[ -]?){11,18}\d\b`)
	fpTunerNameWord        = regexp.MustCompile(`[A-Z]?[a-z]+|[A-Z]+|[0-9]+`)
	fpTunerMaskLongToken   = regexp.MustCompile(`\b[A-Za-z0-9._~+/=-]{24,}\b`)
)

// fpApprovalEntry is a proposal that waits for its approval. What is kept with the
// exclusion comes from here and not from the request that applies it.
type fpApprovalEntry struct {
	ProposalID string
	// RuleTexts holds one text for each scope that the operator can choose.
	RuleTexts   []string
	Provider    string
	Model       string
	Reason      string
	CheckStatus string
	ExpiresAt   time.Time
}

var (
	fpApprovalMu    sync.Mutex
	fpApprovalStore = map[string]fpApprovalEntry{}
)

type fpTunerEventInput struct {
	EventID    string `json:"event_id,omitempty"`
	EventType  string `json:"event_type,omitempty"`
	ObservedAt string `json:"observed_at,omitempty"`
	Method     string `json:"method,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	Host       string `json:"host,omitempty"`
	Path       string `json:"path,omitempty"`
	Query      string `json:"query,omitempty"`
	Policy     string `json:"policy,omitempty"`
	RuleID     int    `json:"rule_id,omitempty"`
	RulePhase  string `json:"rule_phase,omitempty"`
	// AdditionalRuleIDs is set for the provider only: rules that matched the same
	// value and that the exclusion covers too.
	AdditionalRuleIDs []int  `json:"additional_rule_ids,omitempty"`
	Status            int    `json:"status,omitempty"`
	Score             int    `json:"score,omitempty"`
	Reason            string `json:"reason,omitempty"`
	MatchedVariable   string `json:"matched_variable,omitempty"`
	MatchedValue      string `json:"matched_value,omitempty"`
}

type fpTunerProposeBody struct {
	Event      *fpTunerEventInput  `json:"event,omitempty"`
	Events     []fpTunerEventInput `json:"events,omitempty"`
	TargetPath string              `json:"target_path,omitempty"`
}

type fpTunerApproval struct {
	Required bool   `json:"required"`
	Token    string `json:"token,omitempty"`
}

type fpTunerNoProposal struct {
	Decision   string  `json:"decision"`
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence,omitempty"`
}

type fpTunerProposeResult struct {
	Input      fpTunerEventInput    `json:"input"`
	Check      *fptunercheck.Result `json:"check,omitempty"`
	Proposal   *fpTunerProposal     `json:"proposal,omitempty"`
	NoProposal *fpTunerNoProposal   `json:"no_proposal,omitempty"`
	Approval   fpTunerApproval      `json:"approval"`
}

type fpTunerProposeError struct {
	Status  int
	Message string
	Details string
	Err     error
}

func (e *fpTunerProposeError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	if e.Details != "" {
		return e.Details
	}
	return e.Message
}

func (e *fpTunerProposeError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

type fpTunerProposal struct {
	ID         string  `json:"id"`
	Title      string  `json:"title"`
	Summary    string  `json:"summary"`
	Reason     string  `json:"reason"`
	Confidence float64 `json:"confidence"`
	TargetPath string  `json:"target_path"`
	RuleLine   string  `json:"rule_line"`
	// RuleLineSubtree also covers the paths below the observed one. The approval token
	// is valid for either text.
	RuleLineSubtree string `json:"rule_line_subtree,omitempty"`
}

type fpTunerProviderRequest struct {
	Version     string            `json:"version"`
	Model       string            `json:"model,omitempty"`
	Effort      string            `json:"effort,omitempty"`
	Input       fpTunerEventInput `json:"input"`
	TargetPath  string            `json:"target_path"`
	Constraints []string          `json:"constraints"`
}

type fpTunerProviderDecision struct {
	Proposal   *fpTunerProposal
	NoProposal *fpTunerNoProposal
}

type fpTunerRecentWAFBlocksResponse struct {
	Lines []logLine `json:"lines"`
}

type fpTunerApplyBody struct {
	Proposal      fpTunerProposal `json:"proposal"`
	Simulate      *bool           `json:"simulate,omitempty"`
	ApprovalToken string          `json:"approval_token,omitempty"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
}

func ProposeFPTuning(c *gin.Context) {
	var in fpTunerProposeBody
	if err := decodeJSONBodyStrict(c, &in); err != nil && !errors.Is(err, io.EOF) {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	events, source, err := resolveFPTunerEventInputs(in)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "error": err.Error()})
		return
	}

	targetPath, err := selectFPTunerTargetPath(in.TargetPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": err.Error()})
		return
	}

	results := make([]fpTunerProposeResult, 0, len(events))
	decisions := make([]map[string]any, 0, len(events))
	mode := ""
	for _, event := range events {
		result, proposalMode, proposalErr := buildFPTunerProposeResult(c.Request.Context(), event, targetPath, config.FPTunerRequireApproval)
		if proposalErr != nil {
			appendFPTunerAudit(c, "fp_tuner_propose_error", map[string]any{
				"mode":        config.FPTunerProvider,
				"model":       fpTunerModel(),
				"source":      source,
				"count":       len(results),
				"decisions":   decisions,
				"event_id":    event.EventID,
				"rule_id":     event.RuleID,
				"target_path": targetPath,
				"error":       clampText(proposalErr.Error(), fpTunerMaxMatchedValueBytes),
			})
			writeFPTunerProposeError(c, proposalErr)
			return
		}
		if mode == "" || mode == fpTunerLocalMode {
			mode = proposalMode
		}
		decisions = append(decisions, fpTunerDecisionAudit(event, result))
		results = append(results, result)
	}

	appendFPTunerAudit(c, "fp_tuner_propose", map[string]any{
		"mode":              mode,
		"model":             fpTunerModelOfMode(mode),
		"decisions":         decisions,
		"source":            source,
		"count":             len(results),
		"approval_required": config.FPTunerRequireApproval,
		"target_path":       targetPath,
	})
	if len(results) == 1 {
		c.JSON(http.StatusOK, gin.H{
			"ok":               true,
			"contract_version": "fp_tuner.v1",
			"mode":             mode,
			"source":           source,
			"approval":         results[0].Approval,
			"input":            results[0].Input,
			"proposal":         results[0].Proposal,
			"no_proposal":      results[0].NoProposal,
			"check":            results[0].Check,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"contract_version": "fp_tuner.v2",
		"mode":             mode,
		"source":           source,
		"count":            len(results),
		"proposals":        results,
	})
}

func fpTunerDecisionAudit(event fpTunerEventInput, result fpTunerProposeResult) map[string]any {
	decision := map[string]any{"event_id": event.EventID, "rule_id": event.RuleID, "decision": "no_proposal"}
	if result.Proposal != nil {
		decision["decision"], decision["reason"] = "proposal", clampText(result.Proposal.Reason, wafexclusion.MaxReasonBytes)
	} else if result.NoProposal != nil {
		decision["reason"] = clampText(result.NoProposal.Reason, wafexclusion.MaxReasonBytes)
	}
	return decision
}

func ApplyFPTuning(c *gin.Context) {
	var in fpTunerApplyBody
	if err := decodeJSONBodyStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if in.Proposal.ID != "" && !wafexclusion.ProposalIDAllowed(in.Proposal.ID) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "proposal.id must be 1 to 64 letters, digits or . _ : -"})
		return
	}
	if strings.TrimSpace(in.Proposal.RuleLine) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "proposal.rule_line is required"})
		return
	}
	exclusion, err := parseFPTunerRuleLine(in.Proposal.RuleLine)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "error": err.Error()})
		return
	}
	now := time.Now().UTC()
	if in.ExpiresAt != nil {
		if err := wafexclusion.CheckExpiry(*in.ExpiresAt, now); err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "error": err.Error()})
			return
		}
		exclusion.ExpiresAt = *in.ExpiresAt
	}
	targetPath, err := selectFPTunerTargetPath(in.Proposal.TargetPath)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"ok": false, "error": err.Error()})
		return
	}

	simulate := in.Simulate == nil || *in.Simulate
	audit := map[string]any{
		"proposal_id":    in.Proposal.ID,
		"proposal_hash":  proposalHash(in.Proposal),
		"simulate":       simulate,
		"approval_token": in.ApprovalToken != "",
	}

	store, err := requireConfigDBStore()
	if err != nil {
		respondConfigDBStoreRequired(c)
		return
	}
	current, err := store.loadWAFExclusions()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if ifMatch := c.GetHeader("If-Match"); ifMatch != "" && ifMatch != current.ETag {
		c.JSON(http.StatusConflict, gin.H{"error": "conflict", "currentETag": current.ETag})
		return
	}

	exclusion.CreatedAt = now
	exclusion.CreatedBy = clampText(fpTunerActor(c), 255)
	exclusion.ProposalID = in.Proposal.ID
	exclusion.Reason = clampText(strings.TrimSpace(in.Proposal.Reason), wafexclusion.MaxReasonBytes)
	next, added, duplicate, err := current.Document.Add(exclusion, now)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "error": err.Error()})
		return
	}
	if duplicate {
		appendFPTunerExclusionAudit(c, "fp_tuner_apply_duplicate", added, audit)
		c.JSON(http.StatusOK, gin.H{
			"ok":               true,
			"contract_version": "fp_tuner.v1",
			"duplicate":        true,
			"etag":             current.ETag,
			"exclusion_id":     added.ID,
			"hot_reloaded":     false,
			"reloaded_file":    targetPath,
		})
		return
	}

	if err := waf.ValidateWithExclusions(wafExclusionRules(next)); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "error": err.Error()})
		return
	}

	if !simulate && config.FPTunerRequireApproval {
		approval, err := consumeFPTunerApprovalToken(in.ApprovalToken, in.Proposal)
		if err != nil {
			audit["approval_error"] = err.Error()
			appendFPTunerExclusionAudit(c, "fp_tuner_apply_denied", exclusion, audit)
			c.JSON(http.StatusForbidden, gin.H{
				"ok":               false,
				"contract_version": "fp_tuner.v1",
				"error":            fmt.Sprintf("approval required: %v", err),
			})
			return
		}
		exclusion.Provider, exclusion.Model, exclusion.Reason = approval.Provider, approval.Model, approval.Reason
		audit["check"] = approval.CheckStatus
		if next, added, _, err = current.Document.Add(exclusion, now); err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "error": err.Error()})
			return
		}
	}

	if simulate {
		raw, err := next.Marshal()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		exclusion.ID = 0
		appendFPTunerExclusionAudit(c, "fp_tuner_apply_simulate", exclusion, audit)
		c.JSON(http.StatusOK, gin.H{
			"ok":               true,
			"contract_version": "fp_tuner.v1",
			"simulated":        true,
			"hot_reloaded":     false,
			"reloaded_file":    targetPath,
			"preview_etag":     bypassconf.ComputeETag(raw),
		})
		return
	}

	saved, err := store.saveWAFExclusions(current, next, configVersionSourceApply, fpTunerActor(c), "fp tuner apply")
	if err != nil {
		audit["error"] = err.Error()
		appendFPTunerExclusionAudit(c, "fp_tuner_apply_error", added, audit)
		respondWAFExclusionError(c, store, err)
		return
	}

	audit["hot_reloaded"] = true
	appendFPTunerExclusionAudit(c, "fp_tuner_apply_success", added, audit)
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"contract_version": "fp_tuner.v1",
		"etag":             saved.ETag,
		"exclusion_id":     added.ID,
		"hot_reloaded":     true,
		"reloaded_file":    targetPath,
		"saved_at":         saved.SavedAt,
	})
}

type fpTunerExclusionView struct {
	wafexclusion.Exclusion
	Status string `json:"status"`
	// RuleLine can be added to a rule file, for a version that has no list.
	RuleLine string `json:"rule_line"`
}

func newFPTunerExclusionView(exclusion wafexclusion.Exclusion) fpTunerExclusionView {
	status := "active"
	if exclusion.Expired(time.Now()) {
		status = "expired"
	}
	return fpTunerExclusionView{Exclusion: exclusion, Status: status, RuleLine: exclusion.RuleText()}
}

// GetFPTunerExclusions lists the applied exclusions, and those that an earlier version
// left in a rule file.
func GetFPTunerExclusions(c *gin.Context) {
	store, err := requireConfigDBStore()
	if err != nil {
		respondConfigDBStoreRequired(c)
		return
	}
	state, err := store.loadWAFExclusions()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "etag": state.ETag})
		return
	}
	assets, _, _, err := store.loadActiveWAFRuleAssets()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	exclusions := make([]fpTunerExclusionView, 0, len(state.Document.Exclusions))
	for _, exclusion := range state.Document.Exclusions {
		exclusions = append(exclusions, newFPTunerExclusionView(exclusion))
	}
	found := findExclusionsInRuleFiles(assets)
	inRuleFiles := found.Exclusions
	if inRuleFiles == nil {
		inRuleFiles = []ruleFileExclusion{}
	}
	c.JSON(http.StatusOK, gin.H{
		"etag":                     state.ETag,
		"saved_at":                 state.SavedAt,
		"exclusions":               exclusions,
		"max_exclusions":           wafexclusion.MaxExclusions,
		"in_rule_files":            inRuleFiles,
		"unmovable_in_rule_files":  append([]string{}, found.Warnings...),
		"center_exclusions_locked": centerManagesWAFExclusions(),
	})
}

type fpTunerExclusionPutBody struct {
	// ExpiresAt is absent for no change and null for no expiry.
	ExpiresAt json.RawMessage `json:"expires_at"`
	PathMatch string          `json:"path_match"`
}

// PutFPTunerExclusion changes the expiry or makes the scope narrower. A wider scope needs
// a proposal and its approval.
func PutFPTunerExclusion(c *gin.Context) {
	var in fpTunerExclusionPutBody
	if err := decodeJSONBodyStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if len(in.ExpiresAt) == 0 && in.PathMatch == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "expires_at or path_match is required"})
		return
	}
	changeFPTunerExclusion(c, "fp_tuner_exclusion_update", func(doc wafexclusion.Document, exclusion *wafexclusion.Exclusion) (wafexclusion.Document, error) {
		if len(in.ExpiresAt) > 0 {
			var expiresAt *time.Time
			if err := json.Unmarshal(in.ExpiresAt, &expiresAt); err != nil {
				return doc, errors.New("expires_at must be a time as in RFC 3339, or null")
			}
			exclusion.ExpiresAt = time.Time{}
			if expiresAt != nil {
				exclusion.ExpiresAt = *expiresAt
			}
			if err := wafexclusion.CheckExpiry(exclusion.ExpiresAt, time.Now()); err != nil {
				return doc, err
			}
		}
		if in.PathMatch != "" && in.PathMatch != exclusion.PathMatch {
			if !wafexclusion.NarrowerPathMatch(exclusion.PathMatch, in.PathMatch) {
				return doc, fmt.Errorf("path_match can only become narrower than %s", exclusion.PathMatch)
			}
			exclusion.PathMatch = in.PathMatch
			for _, other := range doc.Exclusions {
				if other.ID != exclusion.ID && other.Origin == exclusion.Origin && other.SameEffect(*exclusion) {
					return doc, fmt.Errorf("exclusion %d has this scope already", other.ID)
				}
			}
		}
		return doc.Replace(*exclusion)
	})
}

// DeleteFPTunerExclusion removes an exclusion: the rules inspect the variable again.
func DeleteFPTunerExclusion(c *gin.Context) {
	changeFPTunerExclusion(c, "fp_tuner_exclusion_delete", func(doc wafexclusion.Document, exclusion *wafexclusion.Exclusion) (wafexclusion.Document, error) {
		return doc.Remove(exclusion.ID)
	})
}

func changeFPTunerExclusion(c *gin.Context, event string, change func(wafexclusion.Document, *wafexclusion.Exclusion) (wafexclusion.Document, error)) {
	id, err := strconv.Atoi(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "the exclusion ID must be a number"})
		return
	}
	store, current, ok := loadFPTunerExclusionsForChange(c)
	if !ok {
		return
	}
	exclusion, found := current.Document.Find(id)
	if !found {
		respondWAFExclusionError(c, store, wafexclusion.ErrNotFound)
		return
	}
	if exclusion.Origin == wafexclusion.OriginCenter && centerManagesWAFExclusions() {
		c.JSON(http.StatusConflict, gin.H{"error": "Center manages this exclusion; change it there"})
		return
	}
	next, err := change(current.Document, &exclusion)
	if err == nil {
		err = waf.ValidateWithExclusions(wafExclusionRules(next))
	}
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"ok": false, "error": err.Error()})
		return
	}
	saved, err := store.saveWAFExclusions(current, next, configVersionSourceApply, fpTunerActor(c), strings.ReplaceAll(event, "_", " "))
	if err != nil {
		appendFPTunerExclusionAudit(c, event+"_error", exclusion, map[string]any{"error": err.Error()})
		respondWAFExclusionError(c, store, err)
		return
	}
	appendFPTunerExclusionAudit(c, event, exclusion, nil)
	body := gin.H{"ok": true, "etag": saved.ETag, "hot_reloaded": true, "saved_at": saved.SavedAt}
	if changed, found := saved.Document.Find(id); found {
		body["exclusion"] = newFPTunerExclusionView(changed)
	}
	c.JSON(http.StatusOK, body)
}

func loadFPTunerExclusionsForChange(c *gin.Context) (*wafEventStore, wafExclusionState, bool) {
	store, err := requireConfigDBStore()
	if err != nil {
		respondConfigDBStoreRequired(c)
		return nil, wafExclusionState{}, false
	}
	current, err := store.loadWAFExclusions()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return nil, wafExclusionState{}, false
	}
	if ifMatch := c.GetHeader("If-Match"); ifMatch != "" && ifMatch != current.ETag {
		c.JSON(http.StatusConflict, gin.H{"error": "conflict", "currentETag": current.ETag})
		return nil, wafExclusionState{}, false
	}
	return store, current, true
}

// PostFPTunerExclusionsAdopt moves the exclusions that an earlier version left in a rule
// file to the list, with the scope that they have.
func PostFPTunerExclusionsAdopt(c *gin.Context) {
	store, _, ok := loadFPTunerExclusionsForChange(c)
	if !ok {
		return
	}
	assets, rec, _, err := store.loadActiveWAFRuleAssets()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	const reason = "move the exclusions of the rule files to the list of FP Tuner"
	moved, err := store.moveExclusionsFromRuleFiles(assets, configVersionSourceApply, fpTunerActor(c), reason)
	if err == nil && moved.Count > 0 {
		err = store.writeRuleFilesWithoutExclusions(assets, rec, moved, fpTunerActor(c), reason)
	}
	if err != nil {
		appendFPTunerAudit(c, "fp_tuner_exclusion_adopt_error", map[string]any{"error": err.Error()})
		respondWAFExclusionError(c, store, err)
		return
	}
	appendFPTunerAudit(c, "fp_tuner_exclusion_adopt", map[string]any{"count": moved.Count})
	c.JSON(http.StatusOK, gin.H{"ok": true, "moved": moved.Count, "etag": moved.Current.ETag, "hot_reloaded": moved.Count > 0})
}

func GetFPTunerRecentWAFBlocks(c *gin.Context) {
	path, ok := logFiles["waf"]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "waf log source is not configured"})
		return
	}
	path = resolveLogPath("waf", path)

	limit := clampInt(mustAtoiDefault(c.Query("limit"), 20), 1, 100)
	lines, err := readRecentFPTunerWAFBlockLines(path, limit)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			c.JSON(http.StatusOK, fpTunerRecentWAFBlocksResponse{Lines: nil})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, fpTunerRecentWAFBlocksResponse{Lines: lines})
}

// recentFPTunerBlockEvents returns the recent WAF blocks, the newest first.
func recentFPTunerBlockEvents() ([]fpTunerEventInput, error) {
	path, ok := logFiles["waf"]
	if !ok {
		return nil, errors.New("waf log source is not configured")
	}
	lines, err := readRecentFPTunerWAFBlockLines(resolveLogPath("waf", path), wafblocks.MaxRecords)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	events := make([]fpTunerEventInput, 0, len(lines))
	for _, line := range lines {
		if event, ok := fpTunerEventInputFromLogLine(line); ok {
			events = append(events, event)
		}
	}
	return events, nil
}

// fpTunerBlockReport groups the recent WAF blocks for Center.
func fpTunerBlockReport() (wafblocks.Report, error) {
	events, err := recentFPTunerBlockEvents()
	if err != nil {
		return wafblocks.Report{}, err
	}
	blocks := make([]wafblocks.Block, 0, len(events))
	for _, event := range events {
		blocks = append(blocks, newFPTunerBlock(event))
	}
	return wafblocks.Summarize(blocks), nil
}

// newestFPTunerBlock returns the newest event of a group, as it was observed.
func newestFPTunerBlock(groupID string) (fpTunerEventInput, error) {
	events, err := recentFPTunerBlockEvents()
	if err != nil {
		return fpTunerEventInput{}, err
	}
	for _, event := range events {
		if newFPTunerBlock(event).GroupID() == groupID {
			event = normalizeFPTunerEventInput(event)
			if err := validateFPTunerResolvedEventInput("event", event); err != nil {
				return event, fpTunerRefusal(err.Error())
			}
			return event, nil
		}
	}
	return fpTunerEventInput{}, fpTunerRefusal(fmt.Sprintf("the block is no longer among the latest %d of the log", wafblocks.MaxRecords))
}

// newFPTunerBlock masks the event as for the provider. It leaves out the query, and the
// value that no provider would get.
func newFPTunerBlock(event fpTunerEventInput) wafblocks.Block {
	normalized := normalizeFPTunerEventInput(event)
	proposable := validateFPTunerResolvedEventInput("event", normalized) == nil
	if proposable {
		event = normalized
	} else {
		// A name that no exclusion can hold can be any text of the client.
		event.MatchedVariable = maskSensitiveText(event.MatchedVariable)
	}
	masked := maskFPTunerProviderInput(event)
	block := wafblocks.Block{
		Scheme:     masked.Scheme,
		Host:       masked.Host,
		Path:       masked.Path,
		Method:     masked.Method,
		RuleID:     masked.RuleID,
		Variable:   masked.MatchedVariable,
		Value:      masked.MatchedValue,
		Proposable: proposable,
	}
	// The name of a cookie seldom says that it holds a session.
	if fpTunerCredentialVariable(masked.MatchedVariable) || strings.HasPrefix(masked.MatchedVariable, "REQUEST_COOKIES:") {
		block.Value, block.ValueWithheld = "", true
	}
	block.At, _ = time.Parse(time.RFC3339Nano, event.ObservedAt) // zero for an unknown time
	return block
}

// fpTunerCenterProposal is a proposal that an operator of Center asked for. It stays on the
// Gateway: Center gets the texts to show them, and an approval names one of them.
type fpTunerCenterProposal struct {
	proposal fpTunerProposal
	token    string
	result   wafblocks.Result
}

// fpTunerCenterWork is the work for Center. A proposal waits for the model, so it runs
// beside the loop that reports the status. There is one at a time.
var fpTunerCenterWork struct {
	mu       sync.Mutex
	running  string // ID of the task
	cancel   context.CancelFunc
	done     chan struct{}
	proposal *fpTunerCenterProposal
	applied  wafblocks.Result
}

// runFPTunerCenterTask works on the task and returns its result, or false while there is
// none yet. Center repeats a task until it has the result, so the last ones are kept.
func runFPTunerCenterTask(task wafblocks.Task) (wafblocks.Result, bool) {
	work := &fpTunerCenterWork
	work.mu.Lock()
	defer work.mu.Unlock()
	if task.Action == wafblocks.ActionApply {
		if work.applied.TaskID != task.ID {
			work.applied = applyFPTunerForCenter(task, work.proposal)
		}
		return work.applied, true
	}
	if work.proposal != nil && work.proposal.result.TaskID == task.ID {
		return work.proposal.result, true
	}
	if work.running != "" {
		if work.running != task.ID {
			work.cancel() // the operator does not wait for that one any more
		}
		return wafblocks.Result{}, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	work.running, work.cancel, work.done, work.proposal = task.ID, cancel, done, nil
	go func() {
		defer close(done)
		defer cancel()
		proposal := proposeFPTunerForCenter(ctx, task)
		work.mu.Lock()
		work.running = ""
		if ctx.Err() == nil {
			work.proposal = proposal
		}
		work.mu.Unlock()
		TriggerEdgeDeviceStatusRefresh()
	}()
	return wafblocks.Result{}, false
}

// stopFPTunerCenterWork ends a proposal and waits for it: it reads the DB.
func stopFPTunerCenterWork() {
	fpTunerCenterWork.mu.Lock()
	cancel, done := fpTunerCenterWork.cancel, fpTunerCenterWork.done
	fpTunerCenterWork.mu.Unlock()
	if done != nil {
		cancel()
		<-done
	}
}

func proposeFPTunerForCenter(ctx context.Context, task wafblocks.Task) *fpTunerCenterProposal {
	out := &fpTunerCenterProposal{result: wafblocks.Result{TaskID: task.ID, Action: wafblocks.ActionPropose}}
	audit := map[string]any{"actor": fpTunerCenterActor(task), "center_task": task.ID, "source": "center"}
	event, err := newestFPTunerBlock(task.GroupID)
	var built fpTunerProposeResult
	var mode string
	if err == nil {
		audit["event_id"], audit["rule_id"] = event.EventID, event.RuleID
		built, mode, err = buildFPTunerProposeResult(ctx, event, "", true)
	}
	if err != nil {
		audit["mode"], audit["model"], audit["error"] = config.FPTunerProvider, fpTunerModel(), clampText(err.Error(), fpTunerMaxMatchedValueBytes)
		appendFPTunerAudit(nil, "fp_tuner_propose_error", audit)
		out.result.Outcome, out.result.Error = wafblocks.OutcomeFailed, fpTunerErrorForCenter(err)
		return out
	}
	audit["mode"], audit["model"] = mode, fpTunerModelOfMode(mode)
	audit["decisions"], audit["count"], audit["approval_required"] = []map[string]any{fpTunerDecisionAudit(event, built)}, 1, true
	appendFPTunerAudit(nil, "fp_tuner_propose", audit)

	out.result.Provider, out.result.Model, out.result.Check = mode, fpTunerModelOfMode(mode), fpTunerCheckForCenter(built.Check)
	if built.Proposal == nil {
		out.result.Outcome, out.result.Reason, out.result.Confidence = wafblocks.OutcomeNoProposal, built.NoProposal.Reason, built.NoProposal.Confidence
		return out
	}
	out.proposal, out.token = *built.Proposal, built.Approval.Token
	out.result.Outcome = wafblocks.OutcomeProposed
	out.result.RuleLine, out.result.RuleLineSubtree = built.Proposal.RuleLine, built.Proposal.RuleLineSubtree
	out.result.Title, out.result.Summary, out.result.Reason = built.Proposal.Title, built.Proposal.Summary, built.Proposal.Reason
	out.result.Confidence = built.Proposal.Confidence
	// The operator has the usual time. Center hands an approval out for TaskWait after that.
	out.result.KeptUntil = time.Now().UTC().Add(fpTunerApprovalTTL()).Truncate(time.Second)
	extendFPTunerApproval(out.token, wafblocks.TaskWait)
	return out
}

// fpTunerRefusal is an error whose text is for the operator of Center.
type fpTunerRefusal string

func (e fpTunerRefusal) Error() string { return string(e) }

const (
	fpTunerInternalErrorForCenter = "The Gateway failed to do this. Its audit log or its log has the reason."
	fpTunerProviderErrorForCenter = "The AI provider gave no usable answer. The audit log of the Gateway has the reason."
)

// fpTunerErrorForCenter returns the text of an error only when it is meant for the operator.
// Others can hold paths, the address of the provider or text of the DB.
func fpTunerErrorForCenter(err error) string {
	var refusal fpTunerRefusal
	var proposeErr *fpTunerProposeError
	switch {
	case errors.As(err, &refusal):
		return refusal.Error()
	case errors.Is(err, fptunercheck.ErrExclusionRejected):
		return fptunercheck.ErrExclusionRejected.Error()
	case errors.As(err, &proposeErr) && proposeErr.Status == http.StatusBadGateway:
		return fpTunerProviderErrorForCenter
	case errors.As(err, &proposeErr) && proposeErr.Status == http.StatusUnprocessableEntity:
		return proposeErr.Message
	default:
		return fpTunerInternalErrorForCenter
	}
}

// fpTunerCheckForCenter masks the name of a variable that no exclusion can hold: it can be
// any text of the client.
func fpTunerCheckForCenter(check *fptunercheck.Result) *fptunercheck.Result {
	if check == nil || check.BlockedBy == nil || wafexclusion.NormalizeVariable(check.BlockedBy.Variable) != "" {
		return check
	}
	out, blockedBy := *check, *check.BlockedBy
	blockedBy.Variable = maskSensitiveText(blockedBy.Variable)
	out.BlockedBy = &blockedBy
	return &out
}

func fpTunerCenterActor(task wafblocks.Task) string {
	return "center:" + task.Actor
}

// applyFPTunerForCenter applies the text of the proposal that the operator approved. Center
// names it by its hash, so it cannot put another rule in its place.
func applyFPTunerForCenter(task wafblocks.Task, kept *fpTunerCenterProposal) wafblocks.Result {
	result := wafblocks.Result{TaskID: task.ID, Action: wafblocks.ActionApply}
	audit := map[string]any{"actor": fpTunerCenterActor(task), "center_task": task.ID, "source": "center"}
	added, duplicate, err := applyFPTunerCenterProposal(task, kept, audit)
	if err != nil {
		audit["error"] = err.Error()
		appendFPTunerExclusionAudit(nil, "fp_tuner_apply_error", added, audit)
		result.Outcome, result.Error = wafblocks.OutcomeFailed, fpTunerErrorForCenter(err)
		return result
	}
	event := "fp_tuner_apply_success"
	if duplicate {
		event = "fp_tuner_apply_duplicate"
	}
	appendFPTunerExclusionAudit(nil, event, added, audit)
	result.Outcome, result.ExclusionID, result.Duplicate = wafblocks.OutcomeApplied, added.ID, duplicate
	return result
}

func applyFPTunerCenterProposal(task wafblocks.Task, kept *fpTunerCenterProposal, audit map[string]any) (wafexclusion.Exclusion, bool, error) {
	store := getLogsStatsStore()
	current, err := store.loadWAFExclusions()
	if err != nil {
		return wafexclusion.Exclusion{}, false, err
	}
	proposalID := "center-" + task.ID
	for _, exclusion := range current.Document.Exclusions {
		if exclusion.ProposalID == proposalID {
			return exclusion, false, nil // applied before a restart that lost the result
		}
	}
	if kept == nil || kept.result.TaskID != task.ID || kept.result.Outcome != wafblocks.OutcomeProposed {
		return wafexclusion.Exclusion{}, false, fpTunerRefusal("the Gateway no longer has this proposal; ask for a new one")
	}
	approved := kept.proposal
	if wafblocks.RuleHash(approved.RuleLine) != task.RuleHash {
		approved.RuleLine = approved.RuleLineSubtree
	}
	if wafblocks.RuleHash(approved.RuleLine) != task.RuleHash {
		return wafexclusion.Exclusion{}, false, fpTunerRefusal("the approved rule is not one of the proposal")
	}
	exclusion, err := parseFPTunerRuleLine(approved.RuleLine)
	if err != nil {
		return wafexclusion.Exclusion{}, false, err
	}
	now := time.Now().UTC()
	exclusion.ExpiresAt, exclusion.CreatedAt, exclusion.CreatedBy, exclusion.ProposalID = task.ExpiresAt, now, fpTunerCenterActor(task), proposalID
	if err := wafexclusion.CheckExpiry(exclusion.ExpiresAt, now); err != nil {
		return exclusion, false, fpTunerRefusal(err.Error())
	}
	approval, err := consumeFPTunerApprovalToken(kept.token, approved)
	if err != nil {
		return exclusion, false, fpTunerRefusal("the approval came too late; ask for a new proposal")
	}
	exclusion.Provider, exclusion.Model, exclusion.Reason = approval.Provider, approval.Model, approval.Reason
	audit["check"] = approval.CheckStatus

	for attempt := 0; ; attempt++ {
		next, added, duplicate, err := current.Document.Add(exclusion, now)
		if errors.Is(err, wafexclusion.ErrTooMany) {
			err = fpTunerRefusal(err.Error())
		}
		if err != nil || duplicate {
			return added, duplicate, err
		}
		if err := waf.ValidateWithExclusions(wafExclusionRules(next)); err != nil {
			return exclusion, false, err
		}
		_, err = store.saveWAFExclusions(current, next, configVersionSourceApply, fpTunerCenterActor(task), "fp tuner apply from center")
		if err == nil {
			audit["hot_reloaded"] = true
			return added, false, nil
		}
		if !errors.Is(err, errConfigVersionConflict) || attempt == 3 {
			return exclusion, false, err
		}
		if current, err = store.loadWAFExclusions(); err != nil {
			return exclusion, false, err
		}
	}
}

func resolveFPTunerEventInput(in *fpTunerEventInput) (fpTunerEventInput, string, error) {
	if in != nil {
		norm := normalizeFPTunerEventInput(*in)
		if err := validateFPTunerResolvedEventInput("event", norm); err != nil {
			return fpTunerEventInput{}, "", err
		}
		return norm, "request", nil
	}

	event, source, err := latestSecurityEvent()
	if err != nil {
		return fpTunerEventInput{}, "", err
	}

	norm := normalizeFPTunerEventInput(event)
	if err := validateFPTunerResolvedEventInput("latest_event", norm); err != nil {
		return fpTunerEventInput{}, "", err
	}
	return norm, source, nil
}

func resolveFPTunerEventInputs(in fpTunerProposeBody) ([]fpTunerEventInput, string, error) {
	if in.Event != nil && len(in.Events) > 0 {
		return nil, "", fmt.Errorf("event and events cannot be used together")
	}
	if len(in.Events) > fpTunerMaxEvents {
		return nil, "", fmt.Errorf("events must hold at most %d events", fpTunerMaxEvents)
	}
	if len(in.Events) > 0 {
		out := make([]fpTunerEventInput, 0, len(in.Events))
		for i, raw := range in.Events {
			norm := normalizeFPTunerEventInput(raw)
			if err := validateFPTunerResolvedEventInput(fmt.Sprintf("events[%d]", i), norm); err != nil {
				return nil, "", err
			}
			out = append(out, norm)
		}
		return out, "request_batch", nil
	}
	event, source, err := resolveFPTunerEventInput(in.Event)
	if err != nil {
		return nil, "", err
	}
	return []fpTunerEventInput{event}, source, nil
}

func writeFPTunerProposeError(c *gin.Context, err error) {
	var proposeErr *fpTunerProposeError
	if errors.As(err, &proposeErr) {
		body := gin.H{"ok": false, "error": proposeErr.Message}
		if proposeErr.Details != "" {
			body["details"] = proposeErr.Details
		}
		c.JSON(proposeErr.Status, body)
		return
	}
	c.JSON(http.StatusBadGateway, gin.H{"ok": false, "error": err.Error()})
}

func buildFPTunerProposeResult(ctx context.Context, event fpTunerEventInput, targetPath string, requireApproval bool) (fpTunerProposeResult, string, error) {
	check, err := checkFPTunerExclusion(event)
	if err != nil {
		return fpTunerProposeResult{}, "", &fpTunerProposeError{
			Status:  http.StatusUnprocessableEntity,
			Message: err.Error(),
			Err:     err,
		}
	}
	if fpTunerCredentialVariable(event.MatchedVariable) {
		// No provider can judge a value that it does not get.
		return fpTunerProposeResult{
			Input: event,
			Check: &check,
			NoProposal: &fpTunerNoProposal{
				Decision: "no_proposal",
				Reason:   fmt.Sprintf("The name of %s stands for a credential, so its value was not sent to the provider. Judge this block by hand.", event.MatchedVariable),
			},
			Approval: fpTunerApproval{Required: false},
		}, fpTunerLocalMode, nil
	}
	masked := maskFPTunerProviderInput(event)
	for _, target := range check.Targets[1:] {
		masked.AdditionalRuleIDs = append(masked.AdditionalRuleIDs, target.RuleID)
	}
	providerReq := fpTunerProviderRequest{
		Version:    "v1",
		Model:      fpTunerModel(),
		Effort:     config.FPTunerEffort,
		Input:      masked,
		TargetPath: targetPath,
		Constraints: []string{
			"Target engine is Coraza with ModSecurity-compatible exclusion syntax",
			"Only return one scoped exclusion for the observed existing detection rule_id on the observed host and path",
			"Rule must be a two-line chain: REQUEST_HEADERS:Host exact match, or a default-port-aware regex for http:80 / https:443 only, then REQUEST_URI @beginsWith with ctl:ruleRemoveTargetById",
			"Never generate deny/block rules, signatures, or global disable operations",
			"If this is not a credible false positive or evidence is insufficient, return no_proposal with reason",
		},
	}
	decision, mode, err := requestFPTunerProposal(ctx, providerReq)
	if err != nil {
		return fpTunerProposeResult{}, "", &fpTunerProposeError{
			Status:  http.StatusBadGateway,
			Message: err.Error(),
			Err:     err,
		}
	}
	if decision.NoProposal != nil {
		return fpTunerProposeResult{
			Input:      event,
			Check:      &check,
			NoProposal: decision.NoProposal,
			Approval:   fpTunerApproval{Required: false},
		}, mode, nil
	}
	if decision.Proposal == nil {
		return fpTunerProposeResult{}, "", &fpTunerProposeError{
			Status:  http.StatusBadGateway,
			Message: "provider returned neither proposal nor no_proposal",
			Err:     fmt.Errorf("provider returned neither proposal nor no_proposal"),
		}
	}
	proposal := fillFPTunerProposalDefaults(*decision.Proposal, masked, targetPath)
	parsed, err := parseFPTunerRuleLine(proposal.RuleLine)
	if err != nil {
		return fpTunerProposeResult{}, "", &fpTunerProposeError{
			Status:  http.StatusUnprocessableEntity,
			Message: "provider returned unsafe proposal",
			Details: err.Error(),
			Err:     err,
		}
	}
	// The provider knows the event only in its masked form.
	if err := validateFPTunerProposalBinding(parsed, masked); err != nil {
		return fpTunerProposeResult{}, "", &fpTunerProposeError{
			Status:  http.StatusUnprocessableEntity,
			Message: "provider returned proposal outside the observed Coraza event scope",
			Details: err.Error(),
			Err:     err,
		}
	}
	// The provider has named the scope of the event. The Gateway writes the rule, which
	// is the one that the check tried.
	exact := newFPTunerExclusion(event, wafexclusion.PathExact, check.Targets)
	if err := exact.Validate(); err != nil {
		return fpTunerProposeResult{}, "", &fpTunerProposeError{
			Status:  http.StatusUnprocessableEntity,
			Message: "the event cannot be written as an exclusion",
			Details: err.Error(),
			Err:     err,
		}
	}
	proposal.RuleLine = exact.RuleText()
	proposal.RuleLineSubtree = newFPTunerExclusion(event, wafexclusion.PathSubtree, check.Targets).RuleText()
	result := fpTunerProposeResult{
		Input:    event,
		Check:    &check,
		Proposal: &proposal,
		Approval: fpTunerApproval{Required: requireApproval},
	}
	if requireApproval {
		token, err := issueFPTunerApprovalToken(proposal, fpApprovalEntry{
			Provider:    mode,
			Model:       clampText(providerReq.Model, 255),
			CheckStatus: check.Status,
		})
		if err != nil {
			return fpTunerProposeResult{}, "", &fpTunerProposeError{
				Status:  http.StatusInternalServerError,
				Message: "failed to issue approval token",
				Details: err.Error(),
				Err:     err,
			}
		}
		result.Approval.Token = token
	}
	return result, mode, nil
}

// newFPTunerExclusion returns the exclusion of the targets for the host and path of the
// event.
func newFPTunerExclusion(event fpTunerEventInput, pathMatch string, targets []fptunercheck.Target) wafexclusion.Exclusion {
	host, scheme := wafexclusion.NormalizeHostScope(event.Host, event.Scheme)
	exclusion := wafexclusion.Exclusion{
		Origin:    wafexclusion.OriginLocal,
		Host:      host,
		Scheme:    scheme,
		Path:      wafexclusion.NormalizePath(event.Path),
		PathMatch: pathMatch,
		// A provider may still answer with the rule form of v1.9.0.
		LoadedLast: pathMatch == wafexclusion.PathPrefix,
	}
	for _, target := range targets {
		exclusion.Targets = append(exclusion.Targets, wafexclusion.Target{RuleID: target.RuleID, Variable: target.Variable})
	}
	return exclusion
}

// checkFPTunerExclusion tries the exclusion on the current rules. It returns an error
// when the exclusion cannot have an effect.
func checkFPTunerExclusion(event fpTunerEventInput) (fptunercheck.Result, error) {
	target := fptunercheck.Target{RuleID: event.RuleID, Variable: event.MatchedVariable}
	unavailable := fptunercheck.Result{Status: fptunercheck.StatusUnavailable, Targets: []fptunercheck.Target{target}}
	paths := requestpath.FromURL(&url.URL{Path: event.Path})
	if bypassconf.Match(event.Host, paths, event.Scheme == "https").Action != bypassconf.ACTION_NONE {
		return unavailable, fmt.Errorf("a bypass entry takes this path off the base rules, so an exclusion has no effect")
	}
	current, err := getLogsStatsStore().loadWAFExclusions()
	if errors.Is(err, wafexclusion.ErrUnknownSchema) {
		return unavailable, err
	}
	if err != nil {
		log.Printf("[FP_TUNER][WARN] the exclusion was not tried: %v", err)
		return unavailable, nil
	}
	result, err := fptunercheck.Run(fptunercheck.Event{
		Method: event.Method,
		Host:   event.Host,
		Path:   event.Path,
		Query:  event.Query,
		Value:  event.MatchedValue,
		Target: target,
	}, func(targets []fptunercheck.Target) (waf.Engine, error) {
		if len(targets) == 0 {
			return waf.NewTrialEngine(wafExclusionRules(current.Document))
		}
		next, _, _, err := current.Document.Add(newFPTunerExclusion(event, wafexclusion.PathExact, targets), time.Now())
		if err != nil {
			return nil, err
		}
		return waf.NewTrialEngine(wafExclusionRules(next))
	})
	if errors.Is(err, fptunercheck.ErrExclusionRejected) {
		return unavailable, err
	}
	if err != nil {
		log.Printf("[FP_TUNER][WARN] the exclusion was not tried: %v", err)
		return unavailable, nil
	}
	if by := result.BlockedBy; by != nil && by.RuleID == event.RuleID && by.Variable == event.MatchedVariable {
		return result, fmt.Errorf("rule %d still blocks the observed value with the exclusion", event.RuleID)
	}
	return result, nil
}

func latestWAFBlockEvent() (fpTunerEventInput, error) {
	path, ok := logFiles["waf"]
	if !ok {
		return fpTunerEventInput{}, fmt.Errorf("waf log source is not configured")
	}
	path = resolveLogPath("waf", path)

	if store := getLogsStatsStore(); store != nil {
		event, err := store.LatestWAFBlockEvent(path)
		if err == nil {
			return event, nil
		}
	}

	lines, _, _, _, err := readByLine(path, 120, nil, "")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fpTunerEventInput{}, fmt.Errorf("waf event log not found: %s", path)
		}
		return fpTunerEventInput{}, err
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if event, ok := fpTunerEventInputFromLogLine(lines[i]); ok && event.EventType == "waf_block" {
			event.EventType = ""
			return event, nil
		}
	}

	return fpTunerEventInput{}, fmt.Errorf("no waf_block event found in %s", path)
}

func latestSecurityEvent() (fpTunerEventInput, string, error) {
	if event, err := latestWAFBlockEvent(); err == nil {
		return event, "waf_log", nil
	}

	path, ok := logFiles["waf"]
	if !ok {
		return fpTunerEventInput{}, "", fmt.Errorf("waf log source is not configured")
	}
	path = resolveLogPath("waf", path)

	lines, _, _, _, err := readByLine(path, 120, nil, "")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fpTunerEventInput{}, "", fmt.Errorf("waf event log not found: %s", path)
		}
		return fpTunerEventInput{}, "", err
	}
	for i := len(lines) - 1; i >= 0; i-- {
		if event, ok := fpTunerEventInputFromLogLine(lines[i]); ok {
			return event, "security_log", nil
		}
	}
	return fpTunerEventInput{}, "", fmt.Errorf("no waf_block or semantic_anomaly event found in %s", path)
}

func fpTunerEventInputFromLogLine(ln logLine) (fpTunerEventInput, bool) {
	eventType := strings.TrimSpace(anyToString(ln["event"]))
	switch eventType {
	case "waf_block":
		ruleID, rulePhase := anyToInt(ln["rule_id"]), ""
		if matched, ok := ln["matched_rule_id"]; ok {
			ruleID, rulePhase = anyToInt(matched), anyToString(ln["matched_rule_phase"])
		}
		event := fpTunerEventInput{
			EventID:         anyToString(ln["req_id"]),
			EventType:       eventType,
			ObservedAt:      anyToString(ln["ts"]),
			Method:          anyToString(ln["method"]),
			Scheme:          anyToString(ln["original_scheme"]),
			Host:            firstNonEmptyString(anyToString(ln["original_host"]), anyToString(ln["rewritten_host"])),
			Path:            anyToString(ln["path"]),
			Query:           firstNonEmptyString(anyToString(ln["original_query"]), anyToString(ln["rewritten_query"])),
			Policy:          "waf",
			RuleID:          ruleID,
			RulePhase:       rulePhase,
			Status:          anyToInt(ln["status"]),
			MatchedVariable: anyToString(ln["matched_variable"]),
			MatchedValue:    anyToString(ln["matched_value"]),
		}
		return normalizeFPTunerWAFEventInput(event, ln), true
	case "semantic_anomaly":
		return fpTunerEventInput{
			EventID:    anyToString(ln["req_id"]),
			EventType:  eventType,
			ObservedAt: anyToString(ln["ts"]),
			Method:     anyToString(ln["method"]),
			Path:       anyToString(ln["path"]),
			Policy:     "semantic",
			Status:     anyToInt(ln["status"]),
			Score:      anyToInt(ln["score"]),
			Reason:     firstNonEmptyString(anyToString(ln["reason"]), anyToString(ln["reasons"])),
		}, true
	default:
		return fpTunerEventInput{}, false
	}
}

func normalizeFPTunerWAFEventInput(in fpTunerEventInput, ln logLine) fpTunerEventInput {
	in.Scheme = wafexclusion.NormalizeScheme(in.Scheme)
	in.Host = wafexclusion.NormalizeHost(in.Host)
	in.Query = normalizeFPTunerQuery(in.Query)
	in.MatchedVariable = strings.TrimSpace(in.MatchedVariable)
	in.MatchedValue = strings.TrimSpace(in.MatchedValue)
	if _, ok := ln["matched_rule_id"]; ok || !shouldFallbackToQueryScope(in.MatchedVariable, in.MatchedValue) {
		return in
	}

	query := firstNonEmptyString(anyToString(ln["original_query"]), anyToString(ln["rewritten_query"]))
	query = decodeFPTunerQueryPayload(query)
	if strings.TrimSpace(query) == "" {
		return in
	}

	in.MatchedVariable = "QUERY_STRING"
	in.MatchedValue = clampText(query, fpTunerMaxMatchedValueBytes)
	in.Query = query
	return in
}

func shouldFallbackToQueryScope(variable string, value string) bool {
	variable = strings.TrimSpace(variable)
	value = strings.TrimSpace(value)
	if variable == "" {
		return value == ""
	}
	return strings.HasPrefix(variable, "TX:") || wafexclusion.NormalizeVariable(variable) == ""
}

func decodeFPTunerQueryPayload(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	decoded, err := url.QueryUnescape(trimmed)
	if err != nil {
		return trimmed
	}
	return decoded
}

func readRecentFPTunerWAFBlockLines(path string, limit int) ([]logLine, error) {
	if limit <= 0 {
		return nil, nil
	}

	if store := getLogsStatsStore(); store != nil {
		return store.RecentWAFBlockLogLines(path, limit)
	}

	tail := minInt(maxLinesPerRead, maxInt(limit*10, limit))
	lines, _, _, _, err := readByLine(path, tail, nil, "")
	if err != nil {
		return nil, err
	}

	out := make([]logLine, 0, limit)
	for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
		if strings.TrimSpace(anyToString(lines[i]["event"])) != "waf_block" {
			continue
		}
		out = append(out, normalizeFPTunerWAFLogLine(lines[i]))
	}
	return out, nil
}

func normalizeFPTunerWAFLogLine(ln logLine) logLine {
	out := logLine{}
	for k, v := range ln {
		out[k] = v
	}
	redactLoggedUpstreamURL(out)
	input, ok := fpTunerEventInputFromLogLine(out)
	if !ok || input.EventType != "waf_block" {
		return out
	}
	out["rule_id"] = input.RuleID
	out["matched_variable"] = input.MatchedVariable
	out["matched_value"] = input.MatchedValue
	return out
}

func normalizeFPTunerEventInput(in fpTunerEventInput) fpTunerEventInput {
	in.EventID = strings.TrimSpace(in.EventID)
	in.EventType = strings.TrimSpace(in.EventType)
	in.ObservedAt = strings.TrimSpace(in.ObservedAt)
	in.Method = strings.ToUpper(strings.TrimSpace(in.Method))
	if in.Method == "" {
		in.Method = http.MethodGet
	}
	in.Scheme = wafexclusion.NormalizeScheme(in.Scheme)
	in.Host = wafexclusion.NormalizeHost(in.Host)
	if in.Scheme == "" {
		in.Scheme = wafexclusion.InferScheme(in.Host)
	}
	in.Path = wafexclusion.NormalizePath(in.Path)
	in.Query = normalizeFPTunerQuery(in.Query)
	in.Policy = strings.TrimSpace(in.Policy)
	in.RulePhase = strings.TrimSpace(in.RulePhase)
	in.AdditionalRuleIDs = nil
	if in.Status <= 0 {
		in.Status = http.StatusForbidden
	}
	if in.Score < 0 {
		in.Score = 0
	}
	in.Reason = clampText(strings.TrimSpace(in.Reason), fpTunerMaxMatchedValueBytes)
	in.MatchedVariable = wafexclusion.NormalizeVariable(in.MatchedVariable)
	in.MatchedValue = clampText(strings.TrimSpace(in.MatchedValue), fpTunerMaxMatchedValueBytes)
	return in
}

func validateFPTunerResolvedEventInput(field string, in fpTunerEventInput) error {
	if strings.TrimSpace(in.Host) == "" {
		return fmt.Errorf("%s.host is required", field)
	}
	if strings.TrimSpace(in.Path) == "" {
		return fmt.Errorf("%s.path is required, in UTF-8 and without \\ and %%{", field)
	}
	if in.RuleID <= 0 {
		return fmt.Errorf("%s.rule_id is required", field)
	}
	// An exclusion for these rules would be applied and have no effect.
	if waf.IsRequestBodyPolicyRule(in.RuleID) {
		return fmt.Errorf("%s.rule_id %d stands for a limit of the request body inspection; change waf.request_body or the bypass entry of the path", field, in.RuleID)
	}
	if wafmatch.IsAnomalyEvaluationRule(in.RuleID) {
		return fmt.Errorf("%s.rule_id %d only evaluates the anomaly score; use the ID of the rule that detected the request", field, in.RuleID)
	}
	if strings.TrimSpace(in.MatchedVariable) == "" {
		return fmt.Errorf("%s.matched_variable is required", field)
	}
	return nil
}

func firstNonEmptyString(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			return value
		}
	}
	return ""
}

func normalizeFPTunerQuery(v string) string {
	return clampText(strings.TrimSpace(strings.TrimPrefix(v, "?")), fpTunerMaxMatchedValueBytes)
}

// fpTunerCredentialVariable reports whether the name of the argument, cookie or header
// says that it holds a credential.
func fpTunerCredentialVariable(variable string) bool {
	_, key, _ := strings.Cut(variable, ":")
	lower := strings.ToLower(key)
	for _, part := range []string{"password", "passwd", "passphrase", "secret", "token", "apikey", "credential", "session", "sessid", "creditcard", "cardnumber"} {
		if strings.Contains(lower, part) {
			return true
		}
	}
	// As whole words: "keyword" and "author" are no credentials.
	for _, word := range fpTunerNameWord.FindAllString(key, -1) {
		switch strings.ToLower(word) {
		case "pass", "pwd", "pw", "key", "auth", "authorization", "cookie", "sid", "jwt", "otp", "pin", "cvv", "cvc", "card", "ssn":
			return true
		}
	}
	return false
}

func clampText(v string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(v) <= max {
		return v
	}
	// Cut on a character boundary. A byte cut can leave a partial UTF-8
	// sequence, which a text column may reject.
	cut := max
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(v[cut]); i++ {
		cut--
	}
	return v[:cut]
}

// fpTunerModel returns the model that judges. It is empty when an external provider
// chooses the model.
func fpTunerModel() string {
	return fptunerllm.ModelOrDefault(config.FPTunerProvider, config.FPTunerModel)
}

// fpTunerModelOfMode is empty for an event that was not sent to a model.
func fpTunerModelOfMode(mode string) string {
	if mode == fpTunerLocalMode {
		return ""
	}
	return fpTunerModel()
}

func requestFPTunerProposal(ctx context.Context, req fpTunerProviderRequest) (fpTunerProviderDecision, string, error) {
	switch provider := config.FPTunerProvider; provider {
	case fptunerllm.ProviderOpenAI, fptunerllm.ProviderClaude:
		p, err := requestFPTunerProposalLLM(ctx, provider, req)
		return p, provider, err
	default:
		p, err := requestFPTunerProposalHTTP(ctx, req)
		return p, config.FPTunerProviderHTTP, err
	}
}

// requestFPTunerProposalLLM asks the model for the decision only. The caller builds
// the rule from the event.
func requestFPTunerProposalLLM(ctx context.Context, provider string, req fpTunerProviderRequest) (fpTunerProviderDecision, error) {
	var event bytes.Buffer
	enc := json.NewEncoder(&event)
	enc.SetEscapeHTML(false) // the model should see "<script>", not an escape
	if err := enc.Encode(req.Input); err != nil {
		return fpTunerProviderDecision{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, config.FPTunerTimeout)
	defer cancel()
	answer, err := fptunerllm.Judge(ctx, fptunerllm.Config{
		Provider: provider,
		Endpoint: config.FPTunerEndpoint,
		APIKey:   config.FPTunerAPIKey,
		Model:    req.Model,
		Effort:   req.Effort,
	}, bytes.TrimSpace(event.Bytes()))
	if err != nil {
		return fpTunerProviderDecision{}, err
	}
	if answer.Decision != fptunerllm.DecisionProposal {
		noProposal := normalizeFPTunerNoProposal(fpTunerNoProposal{Reason: answer.Reason, Confidence: answer.Confidence})
		return fpTunerProviderDecision{NoProposal: &noProposal}, nil
	}
	return fpTunerProviderDecision{Proposal: &fpTunerProposal{
		Title:      answer.Title,
		Summary:    answer.Summary,
		Reason:     answer.Reason,
		Confidence: answer.Confidence,
	}}, nil
}

func requestFPTunerProposalHTTP(ctx context.Context, req fpTunerProviderRequest) (fpTunerProviderDecision, error) {
	endpoint := strings.TrimSpace(config.FPTunerEndpoint)
	if endpoint == "" {
		return fpTunerProviderDecision{}, fmt.Errorf("fp_tuner.endpoint is empty")
	}

	body, err := json.Marshal(req)
	if err != nil {
		return fpTunerProviderDecision{}, err
	}

	client := &http.Client{Timeout: config.FPTunerTimeout}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fpTunerProviderDecision{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(config.FPTunerAPIKey); key != "" {
		httpReq.Header.Set("Authorization", "Bearer "+key)
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return fpTunerProviderDecision{}, err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fpTunerProviderDecision{}, fmt.Errorf("provider returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	decision, err := decodeFPTunerProviderResponse(raw)
	if err != nil {
		return fpTunerProviderDecision{}, err
	}
	if decision.Proposal != nil {
		proposal := fillFPTunerProposalDefaults(*decision.Proposal, req.Input, req.TargetPath)
		decision.Proposal = &proposal
	}
	if decision.NoProposal != nil {
		noProposal := normalizeFPTunerNoProposal(*decision.NoProposal)
		decision.NoProposal = &noProposal
	}
	return decision, nil
}

func decodeFPTunerProviderResponse(raw []byte) (fpTunerProviderDecision, error) {
	type decidedProposal struct {
		Decision string `json:"decision,omitempty"`
		fpTunerProposal
	}
	type wrapped struct {
		Decision   string             `json:"decision,omitempty"`
		Proposal   *decidedProposal   `json:"proposal,omitempty"`
		NoProposal *fpTunerNoProposal `json:"no_proposal,omitempty"`
		Reason     string             `json:"reason,omitempty"`
		Confidence float64            `json:"confidence,omitempty"`
	}

	// A field of another type is an error. Reading on would skip the checks below.
	var env wrapped
	if err := json.Unmarshal(raw, &env); err != nil {
		return fpTunerProviderDecision{}, fmt.Errorf("provider response must be fp_tuner proposal json or no_proposal json")
	}
	// no_proposal wins over a rule in the same answer, so that a refusal
	// never turns into an exclusion.
	if env.NoProposal != nil {
		return fpTunerProviderDecision{NoProposal: env.NoProposal}, nil
	}
	if strings.EqualFold(strings.TrimSpace(env.Decision), "no_proposal") {
		return fpTunerProviderDecision{NoProposal: &fpTunerNoProposal{
			Decision:   "no_proposal",
			Reason:     strings.TrimSpace(env.Reason),
			Confidence: env.Confidence,
		}}, nil
	}
	if env.Proposal != nil && strings.EqualFold(strings.TrimSpace(env.Proposal.Decision), "no_proposal") {
		return fpTunerProviderDecision{NoProposal: &fpTunerNoProposal{
			Decision:   "no_proposal",
			Reason:     strings.TrimSpace(env.Proposal.Reason),
			Confidence: env.Proposal.Confidence,
		}}, nil
	}
	if err := validateFPTunerProviderDecision(env.Decision); err != nil {
		return fpTunerProviderDecision{}, err
	}
	if env.Proposal != nil {
		if err := validateFPTunerProviderDecision(env.Proposal.Decision); err != nil {
			return fpTunerProviderDecision{}, err
		}
		if strings.TrimSpace(env.Proposal.RuleLine) != "" || strings.TrimSpace(env.Proposal.Summary) != "" {
			return fpTunerProviderDecision{Proposal: &env.Proposal.fpTunerProposal}, nil
		}
	}

	var direct fpTunerProposal
	if err := json.Unmarshal(raw, &direct); err == nil {
		if strings.TrimSpace(direct.RuleLine) != "" || strings.TrimSpace(direct.Summary) != "" {
			return fpTunerProviderDecision{Proposal: &direct}, nil
		}
	}

	return fpTunerProviderDecision{}, fmt.Errorf("provider response must be fp_tuner proposal json or no_proposal json")
}

func validateFPTunerProviderDecision(decision string) error {
	decision = strings.TrimSpace(decision)
	if decision == "" || strings.EqualFold(decision, "proposal") {
		return nil
	}
	return fmt.Errorf("provider decision must be proposal or no_proposal: %q", clampText(decision, 64))
}

func proposalHash(p fpTunerProposal) string {
	h := sha256.Sum256([]byte(
		strings.TrimSpace(p.ID) + "|" +
			strings.TrimSpace(p.TargetPath) + "|" +
			strings.TrimSpace(p.RuleLine),
	))
	return fmt.Sprintf("%x", h[:])
}

func fpTunerApprovalTTL() time.Duration {
	if ttl := config.FPTunerApprovalTTL; ttl > 0 {
		return ttl
	}
	return 10 * time.Minute
}

func issueFPTunerApprovalToken(proposal fpTunerProposal, entry fpApprovalEntry) (string, error) {
	buf := make([]byte, fpTunerApprovalTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := fmt.Sprintf("%x", buf)
	entry.ProposalID = strings.TrimSpace(proposal.ID)
	entry.RuleTexts = []string{strings.TrimSpace(proposal.RuleLine)}
	if subtree := strings.TrimSpace(proposal.RuleLineSubtree); subtree != "" {
		entry.RuleTexts = append(entry.RuleTexts, subtree)
	}
	entry.Reason = clampText(strings.TrimSpace(proposal.Reason), wafexclusion.MaxReasonBytes)
	entry.ExpiresAt = time.Now().UTC().Add(fpTunerApprovalTTL())

	fpApprovalMu.Lock()
	defer fpApprovalMu.Unlock()
	pruneExpiredFPTunerApprovals(time.Now().UTC())
	fpApprovalStore[token] = entry

	return token, nil
}

func extendFPTunerApproval(token string, by time.Duration) {
	fpApprovalMu.Lock()
	defer fpApprovalMu.Unlock()
	if entry, ok := fpApprovalStore[token]; ok {
		entry.ExpiresAt = entry.ExpiresAt.Add(by)
		fpApprovalStore[token] = entry
	}
}

func consumeFPTunerApprovalToken(token string, proposal fpTunerProposal) (fpApprovalEntry, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return fpApprovalEntry{}, fmt.Errorf("missing approval_token")
	}

	now := time.Now().UTC()

	fpApprovalMu.Lock()
	defer fpApprovalMu.Unlock()
	pruneExpiredFPTunerApprovals(now)

	entry, ok := fpApprovalStore[token]
	if !ok {
		return fpApprovalEntry{}, fmt.Errorf("approval token is invalid or expired")
	}
	delete(fpApprovalStore, token)

	if entry.ProposalID != strings.TrimSpace(proposal.ID) || !slices.Contains(entry.RuleTexts, strings.TrimSpace(proposal.RuleLine)) {
		return fpApprovalEntry{}, fmt.Errorf("approval token does not match proposal")
	}
	return entry, nil
}

func pruneExpiredFPTunerApprovals(now time.Time) {
	for k, v := range fpApprovalStore {
		if now.After(v.ExpiresAt) {
			delete(fpApprovalStore, k)
		}
	}
}

func appendFPTunerAudit(c *gin.Context, event string, fields map[string]any) {
	path := strings.TrimSpace(config.FPTunerAuditFile)
	if path == "" {
		path = defaultFPTunerAuditFile
	}

	info := newAdminAuditInfo(c, event)
	entry := map[string]any{
		"ts":      info.TS,
		"service": info.Service,
		"event":   info.Event,
		"actor":   info.Actor,
	}
	if info.IP != "" {
		entry["ip"] = info.IP
	}
	for k, v := range fields {
		entry[k] = v
	}
	emitJSONLog(entry)
	appendAdminAudit(path, "fp_tuner_audit_write_error", entry)
}

// appendFPTunerExclusionAudit adds what the exclusion covers to the fields.
func appendFPTunerExclusionAudit(c *gin.Context, event string, exclusion wafexclusion.Exclusion, fields map[string]any) {
	entry := map[string]any{
		"host":       exclusion.Host,
		"path":       exclusion.Path,
		"path_match": exclusion.PathMatch,
		"targets":    exclusion.Targets,
	}
	if exclusion.ID != 0 {
		entry["exclusion_id"] = exclusion.ID
	}
	if !exclusion.ExpiresAt.IsZero() {
		entry["expires_at"] = exclusion.ExpiresAt.UTC().Format(time.RFC3339)
	}
	for name, value := range map[string]string{"provider": exclusion.Provider, "model": exclusion.Model, "reason": exclusion.Reason} {
		if value != "" {
			entry[name] = value
		}
	}
	maps.Copy(entry, fields)
	appendFPTunerAudit(c, event, entry)
}

func fpTunerActor(c *gin.Context) string {
	return adminAuditActor(c)
}

func decodeJSONBodyStrict(c *gin.Context, out any) error {
	if c == nil || c.Request == nil || c.Request.Body == nil {
		return io.EOF
	}

	dec := json.NewDecoder(io.LimitReader(c.Request.Body, fpTunerMaxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}

	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("request body must contain a single JSON object")
		}
		return err
	}

	return nil
}

func maskFPTunerProviderInput(in fpTunerEventInput) fpTunerEventInput {
	out := in
	out.RulePhase = ""
	out.MatchedValue = maskSensitiveText(out.MatchedValue)
	// By segment: as a whole, any long path looks like a token.
	segments := strings.Split(out.Path, "/")
	for i, segment := range segments {
		segments[i] = maskSensitiveText(segment)
	}
	out.Path = strings.Join(segments, "/")
	out.Query = maskSensitiveText(out.Query)
	return out
}

func maskSensitiveText(in string) string {
	out := strings.TrimSpace(in)
	if out == "" {
		return ""
	}
	out = fpTunerMaskURLUser.ReplaceAllString(out, "${1}[redacted]@")
	out = fpTunerMaskBearerToken.ReplaceAllString(out, "Bearer [redacted-token]")
	out = fpTunerMaskBasicAuth.ReplaceAllStringFunc(out, func(v string) string {
		// "basic training" is ordinary text. A credential holds "user:password". The log
		// can have cut it off, so a single character at the end is left out.
		encoded := strings.TrimRight(v[strings.LastIndexAny(v, " \t\r\n")+1:], "=")
		if len(encoded)%4 == 1 {
			encoded = encoded[:len(encoded)-1]
		}
		if decoded, err := base64.RawStdEncoding.DecodeString(encoded); err != nil || !bytes.Contains(decoded, []byte(":")) {
			return v
		}
		return "Basic [redacted-token]"
	})
	out = fpTunerMaskJWT.ReplaceAllString(out, "[redacted-jwt]")
	out = fpTunerMaskEmail.ReplaceAllString(out, "[redacted-email]")
	out = fpTunerMaskIPv4.ReplaceAllString(out, "[redacted-ip]")
	out = fpTunerMaskIPv6.ReplaceAllStringFunc(out, func(v string) string {
		address := strings.TrimRight(v, ":.")
		// "a::b" is a name in many languages.
		if parsed, err := netip.ParseAddr(address); err != nil || !parsed.Is6() || len(address) < len("fe80::") {
			return v
		}
		return "[redacted-ip]" + v[len(address):]
	})
	out = fpTunerMaskSecretKV.ReplaceAllString(out, "$1=[redacted]")
	out = fpTunerMaskSecretJSON.ReplaceAllString(out, `${1}"[redacted]"`)
	out = fpTunerMaskSecretXML.ReplaceAllString(out, "${1}[redacted]")
	out = fpTunerMaskSecretColon.ReplaceAllString(out, "${1}[redacted]")
	out = fpTunerMaskLongNumber.ReplaceAllString(out, "[redacted-number]")
	out = fpTunerMaskPhone.ReplaceAllString(out, "[redacted-number]")
	out = fpTunerMaskLongToken.ReplaceAllStringFunc(out, func(v string) string {
		if strings.Contains(v, "/") || strings.Contains(v, ".") {
			return "[redacted-token]"
		}
		hasUpper := strings.IndexFunc(v, func(r rune) bool { return r >= 'A' && r <= 'Z' }) >= 0
		hasLower := strings.IndexFunc(v, func(r rune) bool { return r >= 'a' && r <= 'z' }) >= 0
		hasDigit := strings.IndexFunc(v, func(r rune) bool { return r >= '0' && r <= '9' }) >= 0
		if hasDigit && (hasUpper || hasLower) {
			return "[redacted-token]"
		}
		return v
	})
	return out
}

func fillFPTunerProposalDefaults(proposal fpTunerProposal, in fpTunerEventInput, targetPath string) fpTunerProposal {
	if !wafexclusion.ProposalIDAllowed(proposal.ID) {
		proposal.ID = fmt.Sprintf("fp-%d", time.Now().UTC().Unix())
	}
	if strings.TrimSpace(proposal.Title) == "" {
		proposal.Title = "Scoped false-positive tuning suggestion"
	}
	if strings.TrimSpace(proposal.Summary) == "" {
		proposal.Summary = fmt.Sprintf("Exclude %s from rule %d only on host %s and path %s.", in.MatchedVariable, in.RuleID, in.Host, in.Path)
	}
	if strings.TrimSpace(proposal.Reason) == "" {
		proposal.Reason = "Generated by tukuyomi fp-tuner provider flow"
	}
	if proposal.Confidence <= 0 {
		proposal.Confidence = fpTunerDefaultConfidence
	}
	if proposal.Confidence > 1 && proposal.Confidence <= 100 {
		proposal.Confidence = proposal.Confidence / 100
	}
	if strings.TrimSpace(proposal.TargetPath) == "" {
		proposal.TargetPath = targetPath
	}
	if strings.TrimSpace(proposal.RuleLine) == "" {
		proposal.RuleLine = buildFPTunerRuleLine(in)
	}
	return proposal
}

func normalizeFPTunerNoProposal(in fpTunerNoProposal) fpTunerNoProposal {
	in.Decision = "no_proposal"
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" {
		in.Reason = "Provider could not justify a safe Coraza scoped exclusion for this event."
	}
	if in.Confidence > 1 && in.Confidence <= 100 {
		in.Confidence = in.Confidence / 100
	}
	if in.Confidence < 0 {
		in.Confidence = 0
	}
	return in
}

// buildFPTunerRuleLine returns the exclusion in the form in which a provider names it.
func buildFPTunerRuleLine(in fpTunerEventInput) string {
	return newFPTunerExclusion(in, wafexclusion.PathPrefix, []fptunercheck.Target{{RuleID: in.RuleID, Variable: in.MatchedVariable}}).RuleText()
}

// selectFPTunerTargetPath returns the target_path of the API. It named the rule file that
// took the exclusion before the exclusions had a place of their own, and has no effect.
func selectFPTunerTargetPath(requested string) (string, error) {
	if strings.TrimSpace(requested) != "" {
		return ensureEditableRulePath(requested)
	}
	for _, part := range strings.Split(config.RulesFile, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := ensureEditableRulePath(part); err == nil {
			return p, nil
		}
	}
	// The exclusions have a place of their own, so no rule file is needed.
	return "", nil
}

func parseFPTunerRuleLine(line string) (wafexclusion.Exclusion, error) {
	exclusion, err := wafexclusion.ParseRuleText(line)
	if err != nil {
		return wafexclusion.Exclusion{}, fmt.Errorf("proposal.rule_line %w", err)
	}
	return exclusion, nil
}

func validateFPTunerProposalBinding(parsed wafexclusion.Exclusion, event fpTunerEventInput) error {
	expected := newFPTunerExclusion(event, parsed.PathMatch, []fptunercheck.Target{{RuleID: event.RuleID, Variable: event.MatchedVariable}})
	if err := expected.Validate(); err != nil {
		return fmt.Errorf("observed fp tuner event is incomplete: %w", err)
	}
	if parsed.Host != expected.Host || parsed.Scheme != expected.Scheme {
		return fmt.Errorf("proposal.rule_line must stay on observed host scope %q", expected.Host)
	}
	if parsed.Path != expected.Path {
		return fmt.Errorf("proposal.rule_line must stay on observed path %q", expected.Path)
	}
	if len(parsed.Targets) != 1 || parsed.Targets[0].RuleID != event.RuleID {
		return fmt.Errorf("proposal.rule_line must target only the observed rule_id %d", event.RuleID)
	}
	if parsed.Targets[0].Variable != expected.Targets[0].Variable {
		return fmt.Errorf("proposal.rule_line must target observed matched_variable %q", expected.Targets[0].Variable)
	}
	return nil
}

func anyToString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case fmt.Stringer:
		return t.String()
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	default:
		return ""
	}
}

func anyToInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int8:
		return int(t)
	case int16:
		return int(t)
	case int32:
		return int(t)
	case int64:
		return int(t)
	case uint:
		return int(t)
	case uint32:
		return int(t)
	case uint64:
		return int(t)
	case float64:
		return int(t)
	case json.Number:
		n, err := t.Int64()
		if err == nil {
			return int(n)
		}
		f, err := t.Float64()
		if err == nil {
			return int(f)
		}
		return 0
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(t))
		return n
	default:
		return 0
	}
}
