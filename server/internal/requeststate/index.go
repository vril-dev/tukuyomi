// Package requeststate bounds the lifetime and size of request history tables.
package requeststate

import (
	"container/heap"
	"time"
)

const (
	// MaxKeys limits tables that hold many observations per key.
	MaxKeys = 4096
	// MaxCounters limits tables that hold one small value per key. Their
	// windows and blocks last longer, and a busy site has many clients.
	MaxCounters = 65536
)

// Index uses the same lock as its table. A full table loses the key that
// expires first, so that many short entries do not end a long block. Among
// equal deadlines it loses the least recently updated key.
type Index struct {
	// Limit is the number of keys; 0 means MaxKeys.
	Limit   int
	byKey   map[string]*entry
	expiry  expiryHeap
	updates uint64
}

type entry struct {
	key       string
	expiresAt time.Time
	updated   uint64
	index     int
}

func Store[T any](idx *Index, table map[string]T, key string, value T, now, expiresAt time.Time) {
	Expire(idx, table, now)
	idx.updates++
	if item := idx.byKey[key]; item != nil {
		item.expiresAt, item.updated = expiresAt, idx.updates
		heap.Fix(&idx.expiry, item.index)
	} else {
		limit := idx.Limit
		if limit == 0 {
			limit = MaxKeys
		}
		if len(idx.byKey) >= limit {
			Delete(idx, table, idx.expiry[0].key)
		}
		if idx.byKey == nil {
			idx.byKey = make(map[string]*entry)
		}
		item = &entry{key: key, expiresAt: expiresAt, updated: idx.updates}
		idx.byKey[key] = item
		heap.Push(&idx.expiry, item)
	}
	table[key] = value
}

// Expire removes at most one entry. This makes room for one new key even
// when many windows end at the same time.
func Expire[T any](idx *Index, table map[string]T, now time.Time) {
	if len(idx.expiry) > 0 && !idx.expiry[0].expiresAt.After(now) {
		Delete(idx, table, idx.expiry[0].key)
	}
}

func Delete[T any](idx *Index, table map[string]T, key string) {
	if item := idx.byKey[key]; item != nil {
		heap.Remove(&idx.expiry, item.index)
		delete(idx.byKey, key)
	}
	delete(table, key)
}

func (idx *Index) Clone() Index {
	clone := Index{Limit: idx.Limit, byKey: make(map[string]*entry, len(idx.byKey)), updates: idx.updates}
	for _, item := range idx.expiry {
		copied := *item
		clone.byKey[item.key] = &copied
		clone.expiry = append(clone.expiry, &copied)
	}
	return clone
}

type expiryHeap []*entry

func (h expiryHeap) Len() int { return len(h) }
func (h expiryHeap) Less(i, j int) bool {
	if order := h[i].expiresAt.Compare(h[j].expiresAt); order != 0 {
		return order < 0
	}
	return h[i].updated < h[j].updated
}
func (h expiryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}

func (h *expiryHeap) Push(value any) {
	item := value.(*entry)
	item.index = len(*h)
	*h = append(*h, item)
}

func (h *expiryHeap) Pop() any {
	last := len(*h) - 1
	item := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	return item
}
