package openapirules

import (
	"errors"
	"fmt"
	"testing"
)

func TestAllocatorUsesBlocksThenOverflow(t *testing.T) {
	lock := &Lock{LockVersion: LockVersion, RuleIDBase: 60000, Rules: map[string]int{}}
	a := newAllocator(lock, 60000)

	p1, _ := a.pathID("path /a")
	p2, _ := a.pathID("path /b")
	if p1 != 60100 || p2 != 60200 {
		t.Fatalf("path blocks = %d, %d", p1, p2)
	}
	op, _ := a.opID("op GET /a", p1)
	if op != 60110 {
		t.Fatalf("operation slot = %d", op)
	}
	var last int
	for i := 0; i < 8; i++ {
		last, _ = a.checkID("op GET /a | c"+string(rune('a'+i)), op)
	}
	if last != 60118 {
		t.Fatalf("eighth check = %d, want 60118", last)
	}
	ninth, _ := a.checkID("op GET /a | ci", op)
	if ninth != 69000 || !a.overflow {
		t.Fatalf("ninth check = %d, overflow %v", ninth, a.overflow)
	}
	gate, _ := a.gateID("op GET /a | crs_exclusion", op)
	if gate != 60119 {
		t.Fatalf("gate = %d", gate)
	}
	again, _ := a.checkID("op GET /a | ca", op)
	if again != 60111 {
		t.Fatalf("existing key moved to %d", again)
	}
}

func TestAllocatorSkipsBlocksThatWereEverUsed(t *testing.T) {
	// /old used block 1 and is gone; a new path must not take its block.
	lock := &Lock{LockVersion: LockVersion, RuleIDBase: 60000, Rules: map[string]int{"path /old": 60100, "op GET /old | x": 60111}}
	a := newAllocator(lock, 60000)
	p, _ := a.pathID("path /new")
	if p != 60200 {
		t.Fatalf("new path = %d, want 60200", p)
	}
}

func TestAllocatorReportsExhaustion(t *testing.T) {
	lock := &Lock{LockVersion: LockVersion, RuleIDBase: 60000, Rules: map[string]int{}}
	for id := 60000 + globalFirst; id <= 60000+overflowEnd; id++ {
		lock.Rules[fmt.Sprintf("k%d", id)] = id
	}
	a := newAllocator(lock, 60000)
	if _, err := a.id("new"); !errors.Is(err, ErrRuleIDsExhausted) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseLockRejectsBrokenFiles(t *testing.T) {
	for _, data := range []string{
		"lock_version: 2\nrule_id_base: 60000\nrules: {}\n",
		"lock_version: 1\nrule_id_base: 60000\nrules:\n  a: 59999\n",
		"lock_version: 1\nrule_id_base: 60000\nrules:\n  a: 60001\n  b: 60001\n",
		"lock_version: 1\nrule_id_base: 60000\nrulez: {}\n",
	} {
		if _, err := ParseLock([]byte(data)); err == nil {
			t.Fatalf("lock accepted:\n%s", data)
		}
	}
}

func TestAllocatorUsesUnusedBlockIDsAfterOverflow(t *testing.T) {
	lock := &Lock{LockVersion: LockVersion, RuleIDBase: 60000, Rules: map[string]int{}}
	for id := 60000 + overflowStart; id <= 60000+overflowEnd; id++ {
		lock.Rules[fmt.Sprintf("k%d", id)] = id
	}
	a := newAllocator(lock, 60000)
	id, err := a.id("new")
	if err != nil || id != 60001 {
		t.Fatalf("id = %d, err = %v", id, err)
	}
}
