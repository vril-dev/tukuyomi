package handler

import (
	"strings"
	"sync"
	"time"

	"tukuyomi/internal/requeststate"
)

type botDefenseChallengeFailureFeedbackConfig struct {
	Enabled            bool `json:"enabled"`
	ReputationFeedback int  `json:"reputation_feedback_seconds"`
}

type runtimeBotDefenseChallengeFailureFeedbackConfig struct {
	Enabled            bool
	ReputationFeedback time.Duration
}

type rateLimitFeedbackConfig struct {
	Enabled             bool `json:"enabled"`
	StrikesRequired     int  `json:"strikes_required,omitempty"`
	StrikeWindowSeconds int  `json:"strike_window_seconds,omitempty"`
	AdaptiveOnly        bool `json:"adaptive_only,omitempty"`
	DryRun              bool `json:"dry_run,omitempty"`
}

type runtimeRateLimitFeedbackConfig struct {
	Enabled         bool
	StrikesRequired int
	StrikeWindow    time.Duration
	AdaptiveOnly    bool
	DryRun          bool
}

type botDefenseChallengePendingState struct {
	FlowPolicy        string
	TelemetryRequired bool
	ExpiresAt         time.Time
}

type rateLimitFeedbackState struct {
	Strikes   int
	WindowEnd time.Time
}

var (
	botDefenseChallengeStateMu    sync.Mutex
	botDefenseChallengeStateByKey = map[string]botDefenseChallengePendingState{}
	botDefenseChallengeStateIndex = requeststate.Index{Limit: requeststate.MaxCounters}
	rateLimitFeedbackStateMu      sync.Mutex
	rateLimitFeedbackStateByKey   = map[string]rateLimitFeedbackState{}
	rateLimitFeedbackStateIndex   = requeststate.Index{Limit: requeststate.MaxCounters}
)

func emitRequestSecurityFeedbackLog(evt requestSecurityEvent) {
	logLevel := "INFO"
	if evt.Enforced && !evt.DryRun {
		logLevel = "WARN"
	}
	payload := map[string]any{
		"ts":             evt.TS,
		"service":        "coraza",
		"level":          logLevel,
		"event":          evt.EventType,
		"req_id":         evt.ReqID,
		"trace_id":       evt.TraceID,
		"ip":             evt.ClientIP,
		"country":        evt.Country,
		"country_source": evt.CountrySource,
		"path":           evt.Path,
		"source_plugin":  evt.SourcePlugin,
		"family":         evt.Family,
		"action":         evt.Action,
		"enforced":       evt.Enforced,
		"dry_run":        evt.DryRun,
	}
	if evt.RiskScore > 0 {
		payload["risk_score"] = evt.RiskScore
	}
	if evt.Status > 0 {
		payload["status"] = evt.Status
	}
	if len(evt.Attributes) > 0 {
		payload["attributes"] = evt.Attributes
	}
	emitJSONLogAndAppendEvent(payload)
}

func normalizeBotDefenseChallengeFailureFeedbackConfig(cfg botDefenseChallengeFailureFeedbackConfig) botDefenseChallengeFailureFeedbackConfig {
	if !cfg.Enabled {
		return botDefenseChallengeFailureFeedbackConfig{}
	}
	if cfg.ReputationFeedback < 0 {
		cfg.ReputationFeedback = 0
	}
	if cfg.ReputationFeedback == 0 {
		cfg.ReputationFeedback = 300
	}
	return cfg
}

func normalizeRateLimitFeedbackConfig(cfg rateLimitFeedbackConfig) rateLimitFeedbackConfig {
	if !cfg.Enabled {
		return rateLimitFeedbackConfig{}
	}
	if cfg.StrikesRequired <= 0 {
		cfg.StrikesRequired = 3
	}
	if cfg.StrikeWindowSeconds <= 0 {
		cfg.StrikeWindowSeconds = 300
	}
	return cfg
}

func normalizeBotDefenseScopeKey(scopeKey string) string {
	scope := strings.TrimSpace(scopeKey)
	if scope == "" {
		return botDefenseDefaultScope
	}
	return scope
}

func botDefenseScopedStateKey(scopeKey, ip string) string {
	ip = normalizeClientIP(ip)
	if ip == "" {
		return ""
	}
	return normalizeBotDefenseScopeKey(scopeKey) + "|" + ip
}

func botDefenseChallengeStateKey(scopeKey, ip, userAgent string) string {
	base := botDefenseScopedStateKey(scopeKey, ip)
	userAgent = strings.ToLower(strings.TrimSpace(userAgent))
	if base == "" {
		return ""
	}
	return base + "|" + hashRateLimitKey(userAgent)
}

func rememberBotDefenseChallengeState(scopeKey, ip, userAgent, flowPolicy string, telemetryRequired bool, now, until time.Time) {
	key := botDefenseChallengeStateKey(scopeKey, ip, userAgent)
	if key == "" || until.IsZero() || !until.After(now) {
		return
	}
	botDefenseChallengeStateMu.Lock()
	defer botDefenseChallengeStateMu.Unlock()
	state := botDefenseChallengePendingState{
		FlowPolicy:        strings.TrimSpace(flowPolicy),
		TelemetryRequired: telemetryRequired,
		ExpiresAt:         until.UTC(),
	}
	requeststate.Store(&botDefenseChallengeStateIndex, botDefenseChallengeStateByKey, key, state, now, state.ExpiresAt)
}

func currentBotDefenseChallengeState(scopeKey, ip, userAgent string, now time.Time) (botDefenseChallengePendingState, bool) {
	key := botDefenseChallengeStateKey(scopeKey, ip, userAgent)
	if key == "" {
		return botDefenseChallengePendingState{}, false
	}
	botDefenseChallengeStateMu.Lock()
	defer botDefenseChallengeStateMu.Unlock()
	state, ok := botDefenseChallengeStateByKey[key]
	if !ok {
		return botDefenseChallengePendingState{}, false
	}
	if !state.ExpiresAt.After(now.UTC()) {
		requeststate.Delete(&botDefenseChallengeStateIndex, botDefenseChallengeStateByKey, key)
		return botDefenseChallengePendingState{}, false
	}
	return state, true
}

func clearBotDefenseChallengeState(scopeKey, ip, userAgent string) {
	key := botDefenseChallengeStateKey(scopeKey, ip, userAgent)
	if key == "" {
		return
	}
	botDefenseChallengeStateMu.Lock()
	defer botDefenseChallengeStateMu.Unlock()
	requeststate.Delete(&botDefenseChallengeStateIndex, botDefenseChallengeStateByKey, key)
}

func resetBotDefenseChallengeState() {
	botDefenseChallengeStateMu.Lock()
	defer botDefenseChallengeStateMu.Unlock()
	botDefenseChallengeStateByKey = map[string]botDefenseChallengePendingState{}
	botDefenseChallengeStateIndex = requeststate.Index{Limit: requeststate.MaxCounters}
}

func resetRateLimitFeedbackState() {
	rateLimitFeedbackStateMu.Lock()
	defer rateLimitFeedbackStateMu.Unlock()
	rateLimitFeedbackStateByKey = map[string]rateLimitFeedbackState{}
	rateLimitFeedbackStateIndex = requeststate.Index{Limit: requeststate.MaxCounters}
}

func rateLimitFeedbackStateKey(ip, hostScope string) string {
	ip = normalizeClientIP(ip)
	if ip == "" {
		return ""
	}
	scope := strings.TrimSpace(hostScope)
	if scope == "" {
		scope = rateLimitDefaultScope
	}
	return scope + "|" + ip
}

func applyRateLimitFeedbackEvent(now time.Time, ip, hostScope string, adaptive bool) requestSecurityRateLimitFeedbackResult {
	ip = normalizeClientIP(ip)
	key := rateLimitFeedbackStateKey(ip, hostScope)
	rt := currentRateLimitRuntime()
	if rt == nil || key == "" {
		return requestSecurityRateLimitFeedbackResult{}
	}
	scope := selectRateLimitScope(rt, nil)
	if strings.TrimSpace(hostScope) != "" && hostScope != rateLimitDefaultScope {
		if candidate, ok := rt.Hosts[strings.TrimSpace(hostScope)]; ok {
			scope = rateLimitScopeSelection{
				Raw:               candidate.Raw,
				AllowlistPrefixes: candidate.AllowlistPrefixes,
				AllowCountries:    candidate.AllowCountries,
				Rules:             candidate.Rules,
				DefaultPolicy:     candidate.DefaultPolicy,
				Feedback:          candidate.Feedback,
				ScopeKey:          strings.TrimSpace(hostScope),
			}
		}
	}
	if !scope.Feedback.Enabled {
		return requestSecurityRateLimitFeedbackResult{}
	}
	if scope.Feedback.AdaptiveOnly && !adaptive {
		return requestSecurityRateLimitFeedbackResult{}
	}
	botRT := currentBotDefenseRuntime()
	scopeKey := normalizeBotDefenseScopeKey(hostScope)
	scopeRT := selectBotDefenseRuntimeByScopeKey(botRT, scopeKey)
	if scopeRT == nil || !scopeRT.Quarantine.Enabled {
		return requestSecurityRateLimitFeedbackResult{}
	}

	rateLimitFeedbackStateMu.Lock()
	state := rateLimitFeedbackStateByKey[key]
	if state.WindowEnd.IsZero() || now.After(state.WindowEnd) {
		state = rateLimitFeedbackState{
			WindowEnd: now.Add(scope.Feedback.StrikeWindow),
		}
	}
	state.Strikes++
	strikes := state.Strikes
	promoted := strikes >= scope.Feedback.StrikesRequired
	if promoted {
		requeststate.Delete(&rateLimitFeedbackStateIndex, rateLimitFeedbackStateByKey, key)
	} else {
		requeststate.Store(&rateLimitFeedbackStateIndex, rateLimitFeedbackStateByKey, key, state, now, state.WindowEnd.Add(time.Nanosecond))
	}
	rateLimitFeedbackStateMu.Unlock()

	result := requestSecurityRateLimitFeedbackResult{
		Promoted:  promoted,
		DryRun:    scope.Feedback.DryRun,
		Strikes:   strikes,
		HostScope: scope.ScopeKey,
	}
	if !promoted {
		return result
	}
	if scope.Feedback.DryRun {
		requestSecurityEventStats.AddRateLimitPromotionDryRun()
		return result
	}
	if forceBotDefenseQuarantineForScope(scopeKey, scopeRT, ip, now.UTC()) {
		requestSecurityEventStats.AddRateLimitPromotion()
		if scopeRT.Quarantine.ReputationFeedback > 0 {
			_ = ApplyIPReputationPenaltyForScope(scope.ScopeKey, ip, scopeRT.Quarantine.ReputationFeedback, now.UTC())
		}
	}
	return result
}

func handleRequestSecurityFeedbackEvent(ctx *requestSecurityPluginContext, evt requestSecurityEvent) {
	if ctx == nil {
		return
	}
	switch evt.EventType {
	case requestSecurityEventTypeBotChallengeFailed:
		requestSecurityEventStats.AddBotChallengeFailure()
		scopeKey, _ := evt.Attributes["host_scope"].(string)
		scopeRT := selectBotDefenseRuntimeByScopeKey(currentBotDefenseRuntime(), scopeKey)
		if strings.TrimSpace(scopeKey) == "" {
			scopeRT, scopeKey = selectBotDefenseRuntimeForHost(currentBotDefenseRuntime(), ctx.RequestHost, ctx.RequestTLS)
		}
		if scopeRT == nil || !scopeRT.ChallengeFailureFeedback.Enabled || scopeRT.ChallengeFailureFeedback.ReputationFeedback <= 0 || evt.DryRun || !evt.Enforced {
			return
		}
		ipScopeKey := scopeKey
		penaltyApplied := false
		if strings.TrimSpace(ctx.RequestHost) != "" {
			penaltyApplied = ApplyIPReputationPenaltyForHost(ctx.RequestHost, ctx.RequestTLS, evt.ClientIP, scopeRT.ChallengeFailureFeedback.ReputationFeedback, ctx.Now.UTC())
			ipScopeKey = selectIPReputationScope(currentIPReputationRuntime(), ctx.RequestHost, ctx.RequestTLS).ScopeKey
		} else {
			penaltyApplied = ApplyIPReputationPenaltyForScope(scopeKey, evt.ClientIP, scopeRT.ChallengeFailureFeedback.ReputationFeedback, ctx.Now.UTC())
			ipScopeKey = selectIPReputationScopeByKey(currentIPReputationRuntime(), scopeKey).ScopeKey
		}
		if !penaltyApplied {
			return
		}
		ctx.BotChallengePenaltyApplied = true
		ctx.BotChallengePenaltyTTL = scopeRT.ChallengeFailureFeedback.ReputationFeedback
		requestSecurityEventStats.AddBotChallengePenalty()

		derived := ctx.deriveSecurityEvent(evt, requestSecurityEventSourceFeedbackLoop, "ip_reputation", requestSecurityEventTypeIPReputationFeedback, requestSecurityEventActionBlock)
		derived.Enforced = true
		derived.DryRun = false
		if scope := selectIPReputationScope(currentIPReputationRuntime(), ctx.RequestHost, ctx.RequestTLS); scope.Store != nil {
			derived.Status = scope.Store.BlockStatusCode()
		}
		derived.Attributes = cloneRequestSecurityEventAttributes(derived.Attributes)
		if derived.Attributes == nil {
			derived.Attributes = map[string]any{}
		}
		derived.Attributes["feedback_source"] = requestSecurityEventTypeBotChallengeFailed
		derived.Attributes["host_scope"] = ipScopeKey
		derived.Attributes["bot_host_scope"] = scopeKey
		derived.Attributes["ttl_seconds"] = int(scopeRT.ChallengeFailureFeedback.ReputationFeedback.Seconds())
		published := ctx.publishSecurityEvent(derived)
		emitRequestSecurityFeedbackLog(published)
	case requestSecurityEventTypeRateLimited:
		adaptive, _ := evt.Attributes["adaptive"].(bool)
		hostScope, _ := evt.Attributes["host_scope"].(string)
		result := applyRateLimitFeedbackEvent(ctx.Now.UTC(), evt.ClientIP, hostScope, adaptive)
		if !result.Promoted {
			return
		}
		ctx.RateLimitFeedback = result
		derivedAction := requestSecurityEventActionQuarantine
		if result.DryRun {
			derivedAction = requestSecurityEventActionWouldQuarantine
		}
		derived := ctx.deriveSecurityEvent(evt, requestSecurityEventSourceFeedbackLoop, "rate_limit_feedback", requestSecurityEventTypeRateLimitPromotion, derivedAction)
		derived.Enforced = !result.DryRun
		derived.DryRun = result.DryRun
		if botRT := selectBotDefenseRuntimeByScopeKey(currentBotDefenseRuntime(), result.HostScope); botRT != nil {
			derived.Status = botRT.Quarantine.StatusCode
		}
		derived.Attributes = cloneRequestSecurityEventAttributes(derived.Attributes)
		if derived.Attributes == nil {
			derived.Attributes = map[string]any{}
		}
		derived.Attributes["feedback_source"] = requestSecurityEventTypeRateLimited
		derived.Attributes["strikes"] = result.Strikes
		published := ctx.publishSecurityEvent(derived)
		emitRequestSecurityFeedbackLog(published)
	}
}
