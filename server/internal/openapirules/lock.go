package openapirules

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"go.yaml.in/yaml/v4"
)

// LockVersion is the version of the lock file format.
const LockVersion = 1

// Rule ID layout inside the 10000 IDs that start at Policy.RuleIDBase:
//
//	base+0    .. base+99    rules for the whole rule set
//	base+100  .. base+8999  one block of 100 per path: the path rule at +0,
//	                        operations at +10, +20, ... +80 (the method rule
//	                        at +0, checks at +1..+8, the CRS exclusion at
//	                        +9), the rules that read the path parameters at
//	                        +90 and +91, method not allowed at +98, the jump
//	                        past the other paths at +99
//	base+9000 .. base+9999  overflow, used when a block is full
const (
	pathBlockSize  = 100
	firstPathBlock = 1
	lastPathBlock  = 89
	opSlotSize     = 10
	firstOpSlot    = 1
	lastOpSlot     = 8
	overflowStart  = 9000
	overflowEnd    = 9999
	globalFirst    = 1
	globalLast     = 99
)

// ErrRuleIDsExhausted means the rule set needs more IDs than its range has.
var ErrRuleIDsExhausted = errors.New("the rule set needs more than its 10000 rule IDs; split the description into rule sets with separate rule_id_base values, or start a new lock to drop the IDs of checks that no longer exist")

// Lock maps every check the generator has ever emitted to its rule ID. Keys
// are never removed: a check that disappears keeps its ID, so the ID is not
// given to a different check later, and the check gets the same ID back if
// it returns.
type Lock struct {
	LockVersion int            `yaml:"lock_version"`
	RuleIDBase  int            `yaml:"rule_id_base"`
	Rules       map[string]int `yaml:"rules"`
}

// ParseLock reads a lock file. An empty input is a new lock.
func ParseLock(data []byte) (*Lock, error) {
	l := &Lock{LockVersion: LockVersion, Rules: map[string]int{}}
	if len(bytes.TrimSpace(data)) == 0 {
		return l, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(l); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("lock: %w", err)
	}
	if l.LockVersion != LockVersion {
		return nil, fmt.Errorf("lock: version %d is not supported", l.LockVersion)
	}
	if l.Rules == nil {
		l.Rules = map[string]int{}
	}
	seen := map[int]string{}
	for key, id := range l.Rules {
		if id < l.RuleIDBase || id >= l.RuleIDBase+ruleIDSpan {
			return nil, fmt.Errorf("lock: rule %q has ID %d outside %d-%d", key, id, l.RuleIDBase, l.RuleIDBase+ruleIDSpan-1)
		}
		if other, ok := seen[id]; ok {
			return nil, fmt.Errorf("lock: rules %q and %q share ID %d", other, key, id)
		}
		seen[id] = key
	}
	return l, nil
}

// Marshal writes the lock file. Map keys are written in sorted order.
func (l *Lock) Marshal(header string) ([]byte, error) {
	body, err := marshalYAML(l)
	if err != nil {
		return nil, err
	}
	return append([]byte(header), body...), nil
}

type allocator struct {
	base     int
	lock     *Lock
	used     map[int]bool
	overflow bool
}

func newAllocator(lock *Lock, base int) *allocator {
	a := &allocator{base: base, lock: lock, used: map[int]bool{}}
	for _, id := range lock.Rules {
		a.used[id] = true
	}
	return a
}

func (a *allocator) take(key string, id int) int {
	a.lock.Rules[key] = id
	a.used[id] = true
	return a.note(id)
}

// note records whether an emitted ID comes from the overflow range, whether
// it was allocated now or read from the lock.
func (a *allocator) note(id int) int {
	if id >= a.base+overflowStart {
		a.overflow = true
	}
	return id
}

// id returns the ID of key, allocating the first free preferred ID or the
// first free overflow ID when key is new.
func (a *allocator) id(key string, preferred ...int) (int, error) {
	if id, ok := a.lock.Rules[key]; ok {
		return a.note(id), nil
	}
	for _, id := range preferred {
		if !a.used[id] {
			return a.take(key, id), nil
		}
	}
	for id := a.base + overflowStart; id <= a.base+overflowEnd; id++ {
		if !a.used[id] {
			return a.take(key, id), nil
		}
	}
	// The overflow range is full: take any ID of the range that no block
	// has used, so the whole range is available before generation fails.
	for id := a.base + globalFirst; id < a.base+overflowStart; id++ {
		if !a.used[id] {
			a.overflow = true
			return a.take(key, id), nil
		}
	}
	return 0, ErrRuleIDsExhausted
}

func (a *allocator) blockFree(start, size int) bool {
	for id := start; id < start+size; id++ {
		if a.used[id] {
			return false
		}
	}
	return true
}

// pathID returns the ID of a path rule. A new path takes the first block of
// 100 IDs that has never been used.
func (a *allocator) pathID(key string) (int, error) {
	if id, ok := a.lock.Rules[key]; ok {
		return a.note(id), nil
	}
	for k := firstPathBlock; k <= lastPathBlock; k++ {
		start := a.base + k*pathBlockSize
		if a.blockFree(start, pathBlockSize) {
			return a.take(key, start), nil
		}
	}
	return a.id(key)
}

// pathBlock reports whether a path rule ID starts a path block.
func (a *allocator) pathBlock(pathID int) bool {
	off := pathID - a.base
	return off >= firstPathBlock*pathBlockSize && off <= lastPathBlock*pathBlockSize && off%pathBlockSize == 0
}

// opID returns the ID of an operation's method rule. A new operation takes
// the first unused slot of 10 IDs in its path's block.
func (a *allocator) opID(key string, pathID int) (int, error) {
	if id, ok := a.lock.Rules[key]; ok {
		return a.note(id), nil
	}
	if a.pathBlock(pathID) {
		for j := firstOpSlot; j <= lastOpSlot; j++ {
			start := pathID + j*opSlotSize
			if a.blockFree(start, opSlotSize) {
				return a.take(key, start), nil
			}
		}
	}
	return a.id(key)
}

// opSlot reports whether an operation ID starts a slot in a path block.
func (a *allocator) opSlot(opID int) bool {
	off := (opID - a.base) % pathBlockSize
	block := opID - off
	return a.pathBlock(block) && off >= firstOpSlot*opSlotSize && off <= lastOpSlot*opSlotSize && off%opSlotSize == 0
}

// checkID returns the ID of a check inside an operation.
func (a *allocator) checkID(key string, opID int) (int, error) {
	var preferred []int
	if a.opSlot(opID) {
		for i := 1; i <= 8; i++ {
			preferred = append(preferred, opID+i)
		}
	}
	return a.id(key, preferred...)
}

// gateID returns the ID of the CRS exclusion rule of an operation.
func (a *allocator) gateID(key string, opID int) (int, error) {
	if a.opSlot(opID) {
		return a.id(key, opID+9)
	}
	return a.id(key)
}

// pathLevelID returns the ID of a rule that belongs to a path block at the
// given offset (98 or 99).
func (a *allocator) pathLevelID(key string, pathID, offset int) (int, error) {
	if a.pathBlock(pathID) {
		return a.id(key, pathID+offset)
	}
	return a.id(key)
}

// globalID returns the ID of a rule for the whole rule set.
func (a *allocator) globalID(key string) (int, error) {
	var preferred []int
	for id := a.base + globalFirst; id <= a.base+globalLast; id++ {
		preferred = append(preferred, id)
	}
	return a.id(key, preferred...)
}
