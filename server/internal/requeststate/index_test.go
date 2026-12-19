package requeststate

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

func TestStoreKeepsLongEntryInFullTable(t *testing.T) {
	idx, table := Index{Limit: 8}, map[string]int{}
	now := time.Unix(1200, 0)
	Store(&idx, table, "block", 1, now, now.Add(time.Hour))
	for i := range 100 {
		Store(&idx, table, fmt.Sprint(i), 1, now, now.Add(time.Minute))
	}
	if len(table) != idx.Limit || table["block"] != 1 || table["99"] != 1 {
		t.Fatalf("table=%v", table)
	}
}

// The reference searches the whole table for the key to remove.
func TestStoreMatchesReference(t *testing.T) {
	type reference struct {
		expiresAt time.Time
		updated   int
	}
	for seed := range uint64(200) {
		random := rand.New(rand.NewPCG(seed, 0))
		idx, table := Index{Limit: 1 + random.IntN(8)}, map[string]int{}
		want := map[string]reference{}
		first := func() string {
			var found string
			for key, entry := range want {
				other, ok := want[found]
				if !ok || entry.expiresAt.Before(other.expiresAt) || entry.expiresAt.Equal(other.expiresAt) && entry.updated < other.updated {
					found = key
				}
			}
			return found
		}
		now := time.Unix(1200, 0)
		for step := range 300 {
			now = now.Add(time.Duration(random.IntN(4)-1) * time.Second)
			key := fmt.Sprint(random.IntN(16))
			if random.IntN(8) == 0 {
				Delete(&idx, table, key)
				delete(want, key)
			} else {
				if entry, ok := want[first()]; ok && !entry.expiresAt.After(now) {
					delete(want, first())
				}
				if _, ok := want[key]; !ok && len(want) >= idx.Limit {
					delete(want, first())
				}
				expiresAt := now.Add(time.Duration(random.IntN(5)) * time.Second)
				want[key] = reference{expiresAt, step}
				Store(&idx, table, key, step, now, expiresAt)
			}
			if random.IntN(16) == 0 {
				idx = idx.Clone()
			}
			if len(table) != len(want) || len(idx.byKey) != len(want) || len(idx.expiry) != len(want) {
				t.Fatalf("seed %d step %d: table=%v want=%v", seed, step, table, want)
			}
			for key, entry := range want {
				if got, ok := table[key]; !ok || got != entry.updated {
					t.Fatalf("seed %d step %d: key %s=%d want=%+v", seed, step, key, got, entry)
				}
			}
		}
	}
}
