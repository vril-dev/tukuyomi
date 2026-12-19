package botdefensestate

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"tukuyomi/internal/ratelimitidentity"
	"tukuyomi/internal/requeststate"
)

const defaultScope = "default"

type BehaviorConfig struct {
	Enabled                bool
	WindowSeconds          int
	BurstThreshold         int
	PathFanoutThreshold    int
	UAChurnThreshold       int
	MissingCookieThreshold int
	ScoreThreshold         int
	RiskScorePerSignal     int
}

type BehaviorSnapshot struct {
	RequestCount       int
	PathFanout         int
	UAChurn            int
	MissingCookieCount int
}

type BehaviorState struct {
	WindowID           int64
	RequestCount       int
	MissingCookieCount int
	Paths              map[string]struct{}
	UserAgents         map[string]struct{}
	pathOrder          []string
	userAgentOrder     []string
}

type BehaviorStoreSnapshot struct {
	StateByIP map[string]BehaviorState
	index     requeststate.Index
}

var (
	behaviorMu        sync.Mutex
	behaviorStateByIP = map[string]BehaviorState{}
	behaviorIndex     requeststate.Index
)

func ResetBehavior() {
	behaviorMu.Lock()
	defer behaviorMu.Unlock()
	behaviorStateByIP = map[string]BehaviorState{}
	behaviorIndex = requeststate.Index{}
}

func ObserveBehavior(scopeKey string, cfg BehaviorConfig, clientIP, reqPath, userAgent string, hasValidCookie bool, now time.Time) BehaviorSnapshot {
	if !cfg.Enabled {
		return BehaviorSnapshot{}
	}
	key := stateKey(scopeKey, clientIP)
	if key == "" || cfg.WindowSeconds <= 0 {
		return BehaviorSnapshot{}
	}
	if reqPath == "" {
		reqPath = "/"
	}
	pathKey := ratelimitidentity.HashKey(reqPath)
	uaKey := ""
	if ua := strings.ToLower(strings.TrimSpace(userAgent)); ua != "" {
		uaKey = ratelimitidentity.HashKey(ua)
	}
	windowID := now.Unix() / int64(cfg.WindowSeconds)

	behaviorMu.Lock()
	defer behaviorMu.Unlock()

	state := behaviorStateByIP[key]
	if state.WindowID != windowID {
		state = BehaviorState{
			WindowID:   windowID,
			Paths:      map[string]struct{}{},
			UserAgents: map[string]struct{}{},
		}
	}
	if state.Paths == nil {
		state.Paths = map[string]struct{}{}
	}
	if state.UserAgents == nil {
		state.UserAgents = map[string]struct{}{}
	}
	state.RequestCount++
	state.pathOrder = rememberBehaviorValue(state.Paths, state.pathOrder, pathKey)
	if uaKey != "" {
		state.userAgentOrder = rememberBehaviorValue(state.UserAgents, state.userAgentOrder, uaKey)
	}
	if !hasValidCookie {
		state.MissingCookieCount++
	}
	windowEnd := time.Unix((windowID+1)*int64(cfg.WindowSeconds), 0)
	requeststate.Store(&behaviorIndex, behaviorStateByIP, key, state, now, windowEnd)

	return BehaviorSnapshot{
		RequestCount:       state.RequestCount,
		PathFanout:         len(state.Paths),
		UAChurn:            len(state.UserAgents),
		MissingCookieCount: state.MissingCookieCount,
	}
}

func rememberBehaviorValue(values map[string]struct{}, order []string, key string) []string {
	if _, ok := values[key]; ok {
		return order
	}
	if len(order) >= requeststate.MaxKeys {
		delete(values, order[0])
		order = order[1:]
	}
	values[key] = struct{}{}
	return append(order, key)
}

func EvaluateBehavior(cfg BehaviorConfig, snapshot BehaviorSnapshot) (int, []string) {
	if !cfg.Enabled {
		return 0, nil
	}
	signals := make([]string, 0, 4)
	if snapshot.RequestCount >= cfg.BurstThreshold {
		signals = append(signals, fmt.Sprintf("burst:%d", snapshot.RequestCount))
	}
	if snapshot.PathFanout >= cfg.PathFanoutThreshold {
		signals = append(signals, fmt.Sprintf("path_fanout:%d", snapshot.PathFanout))
	}
	if snapshot.UAChurn >= cfg.UAChurnThreshold {
		signals = append(signals, fmt.Sprintf("ua_churn:%d", snapshot.UAChurn))
	}
	if snapshot.MissingCookieCount >= cfg.MissingCookieThreshold {
		signals = append(signals, fmt.Sprintf("missing_cookie:%d", snapshot.MissingCookieCount))
	}
	if len(signals) < cfg.ScoreThreshold {
		return 0, nil
	}
	return len(signals) * cfg.RiskScorePerSignal, signals
}

func SnapshotBehaviorStore() BehaviorStoreSnapshot {
	behaviorMu.Lock()
	defer behaviorMu.Unlock()
	return BehaviorStoreSnapshot{
		StateByIP: cloneBehaviorStateByIP(behaviorStateByIP),
		index:     behaviorIndex.Clone(),
	}
}

func RestoreBehaviorStore(snapshot BehaviorStoreSnapshot) {
	behaviorMu.Lock()
	defer behaviorMu.Unlock()
	behaviorStateByIP = cloneBehaviorStateByIP(snapshot.StateByIP)
	behaviorIndex = snapshot.index.Clone()
}

func stateKey(scopeKey, ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	scope := strings.TrimSpace(scopeKey)
	if scope == "" {
		scope = defaultScope
	}
	return scope + "|" + ip
}

func cloneBehaviorStateByIP(in map[string]BehaviorState) map[string]BehaviorState {
	out := make(map[string]BehaviorState, len(in))
	for key, state := range in {
		if state.Paths != nil {
			paths := make(map[string]struct{}, len(state.Paths))
			for path := range state.Paths {
				paths[path] = struct{}{}
			}
			state.Paths = paths
			state.pathOrder = append([]string(nil), state.pathOrder...)
		}
		if state.UserAgents != nil {
			userAgents := make(map[string]struct{}, len(state.UserAgents))
			for userAgent := range state.UserAgents {
				userAgents[userAgent] = struct{}{}
			}
			state.UserAgents = userAgents
			state.userAgentOrder = append([]string(nil), state.userAgentOrder...)
		}
		out[key] = state
	}
	return out
}
