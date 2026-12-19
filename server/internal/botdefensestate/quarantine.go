package botdefensestate

import (
	"sync"
	"time"

	"tukuyomi/internal/requeststate"
)

type QuarantineConfig struct {
	Enabled         bool
	Threshold       int
	StrikesRequired int
	StrikeWindow    time.Duration
	TTL             time.Duration
	StatusCode      int
}

type QuarantineState struct {
	Strikes      int
	WindowEnd    time.Time
	BlockedUntil time.Time
}

type QuarantineStoreSnapshot struct {
	StateByIP map[string]QuarantineState
	index     requeststate.Index
}

var (
	quarantineMu        sync.Mutex
	quarantineStateByIP = map[string]QuarantineState{}
	quarantineIndex     = requeststate.Index{Limit: requeststate.MaxCounters}
)

func ResetQuarantine() {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	quarantineStateByIP = map[string]QuarantineState{}
	quarantineIndex = requeststate.Index{Limit: requeststate.MaxCounters}
}

func QuarantineStatus(scopeKey string, cfg QuarantineConfig, ip string, now time.Time) (bool, int, time.Time) {
	key := stateKey(scopeKey, ip)
	if !cfg.Enabled || key == "" {
		return false, 0, time.Time{}
	}
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	state, ok := quarantineStateByIP[key]
	if !ok {
		return false, 0, time.Time{}
	}
	if !state.BlockedUntil.IsZero() && now.Before(state.BlockedUntil) {
		return true, cfg.StatusCode, state.BlockedUntil
	}
	if !state.BlockedUntil.IsZero() && !now.Before(state.BlockedUntil) {
		requeststate.Delete(&quarantineIndex, quarantineStateByIP, key)
	}
	return false, 0, time.Time{}
}

func MaybeEscalateQuarantine(scopeKey string, cfg QuarantineConfig, ip string, riskScore int, now time.Time) bool {
	key := stateKey(scopeKey, ip)
	if !cfg.Enabled || key == "" || riskScore < cfg.Threshold {
		return false
	}
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	state := quarantineStateByIP[key]
	if state.WindowEnd.IsZero() || now.After(state.WindowEnd) {
		state = QuarantineState{
			WindowEnd: now.Add(cfg.StrikeWindow),
		}
	}
	state.Strikes++
	if state.Strikes >= cfg.StrikesRequired {
		state.BlockedUntil = now.Add(cfg.TTL)
	}
	expiresAt := state.BlockedUntil
	if expiresAt.IsZero() {
		expiresAt = state.WindowEnd.Add(time.Nanosecond)
	}
	requeststate.Store(&quarantineIndex, quarantineStateByIP, key, state, now, expiresAt)
	return !state.BlockedUntil.IsZero() && now.Before(state.BlockedUntil)
}

func ForceQuarantine(scopeKey string, cfg QuarantineConfig, ip string, now time.Time) bool {
	key := stateKey(scopeKey, ip)
	if !cfg.Enabled || key == "" {
		return false
	}
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	state := quarantineStateByIP[key]
	alreadyBlocked := !state.BlockedUntil.IsZero() && now.Before(state.BlockedUntil)
	if state.Strikes < cfg.StrikesRequired {
		state.Strikes = cfg.StrikesRequired
	}
	state.WindowEnd = now.Add(cfg.StrikeWindow)
	state.BlockedUntil = now.Add(cfg.TTL)
	requeststate.Store(&quarantineIndex, quarantineStateByIP, key, state, now, state.BlockedUntil)
	return !alreadyBlocked
}

func SnapshotQuarantineStore() QuarantineStoreSnapshot {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	return QuarantineStoreSnapshot{
		StateByIP: cloneQuarantineStateByIP(quarantineStateByIP),
		index:     quarantineIndex.Clone(),
	}
}

func RestoreQuarantineStore(snapshot QuarantineStoreSnapshot) {
	quarantineMu.Lock()
	defer quarantineMu.Unlock()
	quarantineStateByIP = cloneQuarantineStateByIP(snapshot.StateByIP)
	quarantineIndex = snapshot.index.Clone()
}

func cloneQuarantineStateByIP(in map[string]QuarantineState) map[string]QuarantineState {
	out := make(map[string]QuarantineState, len(in))
	for key, state := range in {
		out[key] = state
	}
	return out
}
