package opaauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
	"time"
)

type cacheEntry struct {
	decision  *Decision
	expiresAt time.Time
	epoch     uint64
}

// DecisionCache is a thread-safe bounded TTL cache invalidated automatically on policy epoch bump.
type DecisionCache struct {
	mu         sync.RWMutex
	entries    map[string]cacheEntry
	ttl        time.Duration
	maxEntries int
	lastEpoch  uint64
}

func NewDecisionCache(ttl time.Duration, maxEntries int) *DecisionCache {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &DecisionCache{
		entries:    make(map[string]cacheEntry, 256),
		ttl:        ttl,
		maxEntries: maxEntries,
	}
}

func (c *DecisionCache) BuildKey(epoch uint64, input *PolicyInput) string {
	// Include everything that can affect an OPA decision (except wall-clock seconds,
	// bucketed to minute resolution so time-window rules remain fresh within 60s).
	bucket := input.Request.TimestampSec / 60
	payload := struct {
		Epoch     uint64            `json:"e"`
		Stage     string            `json:"s"`
		Subgraph  string            `json:"sg"`
		Resource  map[string]any    `json:"res"`
		ClientIP  string            `json:"ip"`
		Headers   map[string]string `json:"h"`
		TimeBkt   int64             `json:"tb"`
		Auth      AuthInput         `json:"a"`
		Operation OperationInput    `json:"o"`
	}{
		Epoch:     epoch,
		Stage:     input.Stage,
		Subgraph:  input.Subgraph,
		Resource:  input.Resource,
		ClientIP:  input.Request.ClientIP,
		Headers:   input.Request.Headers,
		TimeBkt:   bucket,
		Auth:      input.Auth,
		Operation: input.Operation,
	}
	raw, _ := json.Marshal(payload)
	sum := sha256.Sum256(raw)
	return strconv.FormatUint(epoch, 10) + ":" + hex.EncodeToString(sum[:])
}

func (c *DecisionCache) Get(key string, epoch uint64) (*Decision, bool) {
	now := time.Now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if entry.epoch != epoch || now.After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.entries, key)
		c.mu.Unlock()
		return nil, false
	}
	cp := *entry.decision
	cp.CacheHit = true
	return &cp, true
}

func (c *DecisionCache) Set(key string, epoch uint64, d *Decision) {
	if d == nil || d.FailOpen {
		return
	}
	cp := *d
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch != c.lastEpoch {
		// Policy reloaded: drop stale entries immediately.
		clear(c.entries)
		c.lastEpoch = epoch
	}
	if len(c.entries) >= c.maxEntries {
		now := time.Now()
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxEntries {
			// Evict an arbitrary chunk to keep cache bounded under burst traffic.
			removed := 0
			for k := range c.entries {
				delete(c.entries, k)
				removed++
				if removed >= c.maxEntries/4 {
					break
				}
			}
		}
	}
	c.entries[key] = cacheEntry{
		decision:  &cp,
		expiresAt: time.Now().Add(c.ttl),
		epoch:     epoch,
	}
}

func (c *DecisionCache) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries)
}
