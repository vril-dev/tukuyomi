package botdefensestate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"tukuyomi/internal/ratelimitidentity"
)

func TestBehaviorTracksScopedSignals(t *testing.T) {
	ResetBehavior()
	t.Cleanup(ResetBehavior)

	cfg := BehaviorConfig{
		Enabled:                true,
		WindowSeconds:          60,
		BurstThreshold:         10,
		PathFanoutThreshold:    2,
		UAChurnThreshold:       2,
		MissingCookieThreshold: 2,
		ScoreThreshold:         2,
		RiskScorePerSignal:     3,
	}
	now := time.Unix(1_700_000_000, 0).UTC()

	_ = ObserveBehavior("one.example", cfg, "10.0.0.1", "/a", "Agent/A", false, now)
	snapshot := ObserveBehavior("one.example", cfg, "10.0.0.1", "/b", "Agent/B", false, now.Add(time.Second))
	score, signals := EvaluateBehavior(cfg, snapshot)
	if score != 9 {
		t.Fatalf("score=%d want=9 signals=%v", score, signals)
	}
	for _, want := range []string{"path_fanout:2", "ua_churn:2", "missing_cookie:2"} {
		if !slices.Contains(signals, want) {
			t.Fatalf("signal %q missing from %v", want, signals)
		}
	}

	isolated := ObserveBehavior("two.example", cfg, "10.0.0.1", "/a", "Agent/A", false, now.Add(2*time.Second))
	if isolated.PathFanout != 1 || isolated.UAChurn != 1 || isolated.MissingCookieCount != 1 {
		t.Fatalf("scoped state leaked: %#v", isolated)
	}
}

func TestBehaviorSnapshotRestoreClones(t *testing.T) {
	ResetBehavior()
	t.Cleanup(ResetBehavior)

	cfg := BehaviorConfig{Enabled: true, WindowSeconds: 60}
	now := time.Unix(1_700_000_100, 0).UTC()
	ObserveBehavior("", cfg, "10.0.0.2", "/a", "Agent/A", false, now)

	snapshot := SnapshotBehaviorStore()
	state := snapshot.StateByIP["default|10.0.0.2"]
	state.Paths["/mutated"] = struct{}{}
	snapshot.StateByIP["default|10.0.0.2"] = state
	RestoreBehaviorStore(snapshot)

	restored := SnapshotBehaviorStore()
	if _, ok := restored.StateByIP["default|10.0.0.2"].Paths["/mutated"]; !ok {
		t.Fatal("restore should use the provided snapshot")
	}
	state = restored.StateByIP["default|10.0.0.2"]
	state.Paths["/later"] = struct{}{}
	restored.StateByIP["default|10.0.0.2"] = state
	fresh := SnapshotBehaviorStore()
	if _, ok := fresh.StateByIP["default|10.0.0.2"].Paths["/later"]; ok {
		t.Fatal("snapshot mutation escaped into store")
	}
}

func TestBehaviorStoreBoundsClients(t *testing.T) {
	ResetBehavior()
	t.Cleanup(ResetBehavior)
	const limit = 4096
	cfg := BehaviorConfig{Enabled: true, WindowSeconds: 60}
	now := time.Unix(1200, 0).UTC()
	for i := range limit {
		ObserveBehavior("", cfg, fmt.Sprintf("2001:db8::%x", i), "/", "", false, now)
	}
	RestoreBehaviorStore(SnapshotBehaviorStore())
	ObserveBehavior("", cfg, "192.0.2.1", "/", "", false, now)
	if len(behaviorStateByIP) != limit || behaviorStateByIP["default|2001:db8::0"].RequestCount != 0 || behaviorStateByIP["default|192.0.2.1"].RequestCount != 1 {
		t.Fatalf("unexpected behavior state after update, keys=%d", len(behaviorStateByIP))
	}
}

func TestBehaviorStoreBoundsDistinctValues(t *testing.T) {
	ResetBehavior()
	t.Cleanup(ResetBehavior)
	const limit = 4096
	cfg := BehaviorConfig{Enabled: true, WindowSeconds: 60}
	now := time.Unix(1200, 0).UTC()
	var snapshot BehaviorSnapshot
	for i := range limit + 1 {
		snapshot = ObserveBehavior("", cfg, "192.0.2.1", fmt.Sprintf("/%d", i), fmt.Sprintf("Agent-%d", i), false, now)
	}
	if snapshot.RequestCount != limit+1 || snapshot.PathFanout != limit || snapshot.UAChurn != limit {
		t.Fatalf("unexpected bounded snapshot: %+v", snapshot)
	}
	state := behaviorStateByIP["default|192.0.2.1"]
	if _, ok := state.Paths[ratelimitidentity.HashKey("/0")]; ok {
		t.Fatal("oldest path retained")
	}
	if _, ok := state.UserAgents[ratelimitidentity.HashKey("agent-0")]; ok {
		t.Fatal("oldest User-Agent retained")
	}
	next := ObserveBehavior("", cfg, "192.0.2.1", "/", "Agent", false, now.Add(time.Minute))
	if next.PathFanout != 1 || next.UAChurn != 1 {
		t.Fatalf("unexpected next window: %+v", next)
	}
}

func TestBehaviorStoreKeepsShortKeys(t *testing.T) {
	ResetBehavior()
	t.Cleanup(ResetBehavior)
	cfg := BehaviorConfig{Enabled: true, WindowSeconds: 60}
	now := time.Unix(1200, 0).UTC()
	value := strings.Repeat("a", 1024)
	ObserveBehavior("", cfg, "192.0.2.1", "/"+value, value, false, now)
	snapshot := ObserveBehavior("", cfg, "192.0.2.1", "/"+value+"b", strings.ToUpper(value), false, now)
	if snapshot.PathFanout != 2 || snapshot.UAChurn != 1 {
		t.Fatalf("unexpected behavior snapshot: %+v", snapshot)
	}
	state := behaviorStateByIP["default|192.0.2.1"]
	for _, values := range []map[string]struct{}{state.Paths, state.UserAgents} {
		for key := range values {
			if len(key) > 64 {
				t.Fatalf("behavior key length=%d", len(key))
			}
		}
	}
}
