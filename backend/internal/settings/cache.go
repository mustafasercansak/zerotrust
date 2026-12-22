package settings

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"
)

const cacheTTL = time.Minute

type cacheStore interface {
	Get(ctx context.Context, key string) (string, error)
}

// Cache wraps Repository with a per-key TTL so high-frequency callers (e.g.
// every login) don't hammer the DB. Stale after cacheTTL — acceptable for
// admin-set configuration values.
type Cache struct {
	repo cacheStore
	mu   sync.RWMutex
	vals map[string]cachedEntry
	// written counts the Written calls per key, so that a query which began before
	// a write neither puts the old value back nor returns it.
	written map[string]int
}

type cachedEntry struct {
	value   string
	expires time.Time
}

func NewCache(repo cacheStore) *Cache {
	return &Cache{repo: repo, vals: make(map[string]cachedEntry), written: make(map[string]int)}
}

// read returns the value of key and whether there is one. When the store cannot
// be read it returns the last known value, however old: the default of an
// allowlist is "everybody", so a failing query must not switch the list off.
func (c *Cache) read(ctx context.Context, key string) (string, bool) {
	c.mu.RLock()
	entry, ok := c.vals[key]
	written := c.written[key]
	c.mu.RUnlock()
	if ok && time.Now().Before(entry.expires) {
		return entry.value, true
	}

	val, err := c.repo.Get(ctx, key)

	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.written[key] != written:
		// Written meanwhile: whatever the query says may be from before that.
	case err == nil:
		c.vals[key] = cachedEntry{value: val, expires: time.Now().Add(cacheTTL)}
	case errors.Is(err, ErrNotFound):
		delete(c.vals, key)
	}
	entry, ok = c.vals[key]
	if err != nil && !errors.Is(err, ErrNotFound) {
		slog.Warn("setting not readable", "key", key, "last_known_value_used", ok, "error", err)
	}
	return entry.value, ok
}

// Preload reads keys at startup, so that a last known value exists from the
// first request on. A missing setting is fine, an unreadable one is an error.
func (c *Cache) Preload(ctx context.Context, keys ...string) error {
	for _, key := range keys {
		val, err := c.repo.Get(ctx, key)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read setting %s: %w", key, err)
		}
		c.mu.Lock()
		c.vals[key] = cachedEntry{value: val, expires: time.Now().Add(cacheTTL)}
		c.mu.Unlock()
	}
	return nil
}

func (c *Cache) GetInt(ctx context.Context, key string, defaultVal int) int {
	if val, ok := c.read(ctx, key); ok {
		if n, err := strconv.Atoi(val); err == nil {
			return n
		}
	}
	return defaultVal
}

func (c *Cache) GetString(ctx context.Context, key string, defaultVal string) string {
	if val, ok := c.read(ctx, key); ok {
		return val
	}
	return defaultVal
}

func (c *Cache) GetBool(ctx context.Context, key string, defaultVal bool) bool {
	if val, ok := c.read(ctx, key); ok {
		if b, err := strconv.ParseBool(val); err == nil {
			return b
		}
	}
	return defaultVal
}

// Written takes note of a value that was just stored. The next read still queries
// the store; if that fails, this is the last known value and not the one before.
// Calls must come in the order in which the values were stored.
func (c *Cache) Written(key, value string) {
	c.mu.Lock()
	c.vals[key] = cachedEntry{value: value}
	c.written[key]++
	c.mu.Unlock()
}
