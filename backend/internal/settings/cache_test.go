package settings

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeCacheStore struct {
	values map[string]string
	err    error
	calls  []string
}

func (f *fakeCacheStore) Get(ctx context.Context, key string) (string, error) {
	f.calls = append(f.calls, key)
	if f.err != nil {
		return "", f.err
	}
	return f.values[key], nil
}

func TestCacheGetIntCachesParsedValue(t *testing.T) {
	store := &fakeCacheStore{values: map[string]string{"max_sessions_per_user": "5"}}
	cache := NewCache(store)

	if got := cache.GetInt(context.Background(), "max_sessions_per_user", 1); got != 5 {
		t.Fatalf("GetInt=%d want=5", got)
	}
	if got := cache.GetInt(context.Background(), "max_sessions_per_user", 1); got != 5 {
		t.Fatalf("GetInt cached=%d want=5", got)
	}
	if len(store.calls) != 1 {
		t.Fatalf("store calls=%d want=1", len(store.calls))
	}
}

func TestCacheGetIntReturnsDefaultOnParseOrRepoError(t *testing.T) {
	cache := NewCache(&fakeCacheStore{values: map[string]string{"bad": "nope"}})
	if got := cache.GetInt(context.Background(), "bad", 9); got != 9 {
		t.Fatalf("GetInt=%d want=9", got)
	}

	cache = NewCache(&fakeCacheStore{err: errors.New("boom")})
	if got := cache.GetInt(context.Background(), "missing", 7); got != 7 {
		t.Fatalf("GetInt=%d want=7", got)
	}
}

func TestCacheGetStringReturnsCachedValue(t *testing.T) {
	store := &fakeCacheStore{values: map[string]string{"key": "val"}}
	cache := NewCache(store)
	cache.GetString(context.Background(), "key", "default") // populate cache
	got := cache.GetString(context.Background(), "key", "default")
	if got != "val" {
		t.Fatalf("GetString cached=%q want=val", got)
	}
	if len(store.calls) != 1 {
		t.Fatalf("store calls=%d want=1 (second call must use cache)", len(store.calls))
	}
}

func TestCacheGetStringCachesAndRefreshesExpiredValue(t *testing.T) {
	store := &fakeCacheStore{values: map[string]string{"password_complexity": "strong"}}
	cache := NewCache(store)

	if got := cache.GetString(context.Background(), "password_complexity", "low"); got != "strong" {
		t.Fatalf("GetString=%q want=strong", got)
	}

	cache.mu.Lock()
	cache.vals["password_complexity"] = cachedEntry{value: "stale", expires: time.Now().Add(-time.Second)}
	cache.mu.Unlock()
	store.values["password_complexity"] = "medium"

	if got := cache.GetString(context.Background(), "password_complexity", "low"); got != "medium" {
		t.Fatalf("GetString after expiry=%q want=medium", got)
	}
	if len(store.calls) != 2 {
		t.Fatalf("store calls=%d want=2", len(store.calls))
	}
}

func TestCacheGetStringReturnsDefaultOnRepoError(t *testing.T) {
	cache := NewCache(&fakeCacheStore{err: errors.New("boom")})
	if got := cache.GetString(context.Background(), "password_complexity", "strong"); got != "strong" {
		t.Fatalf("GetString=%q want=strong", got)
	}
}

func TestCacheGetIntCachedNonIntegerReturnsDefault(t *testing.T) {
	store := &fakeCacheStore{values: map[string]string{"key": "nope"}}
	cache := NewCache(store)
	cache.GetInt(context.Background(), "key", 7) // populates cache with "nope"
	got := cache.GetInt(context.Background(), "key", 7)
	if got != 7 {
		t.Fatalf("GetInt with cached non-int=%d want=7", got)
	}
	if len(store.calls) != 1 {
		t.Fatalf("store calls=%d want=1 (second call must use cache)", len(store.calls))
	}
}

func TestCacheGetBoolCachesAndFallsBackToDefault(t *testing.T) {
	store := &fakeCacheStore{values: map[string]string{"global_mfa_required": "true", "bad": "not-bool"}}
	cache := NewCache(store)

	if got := cache.GetBool(context.Background(), "global_mfa_required", false); !got {
		t.Fatal("GetBool returned false want true")
	}
	if got := cache.GetBool(context.Background(), "global_mfa_required", false); !got {
		t.Fatal("GetBool cached returned false want true")
	}
	if len(store.calls) != 1 {
		t.Fatalf("store calls=%d want=1", len(store.calls))
	}

	if got := cache.GetBool(context.Background(), "bad", true); !got {
		t.Fatal("GetBool malformed value should return default true")
	}

	cache = NewCache(&fakeCacheStore{err: errors.New("boom")})
	if got := cache.GetBool(context.Background(), "global_mfa_required", true); !got {
		t.Fatal("GetBool repo error should return default true")
	}
}

func TestCacheGetBoolCachedNonBoolReturnsDefault(t *testing.T) {
	store := &fakeCacheStore{values: map[string]string{"key": "nope"}}
	cache := NewCache(store)
	cache.GetBool(context.Background(), "key", true) // populates cache with "nope"
	got := cache.GetBool(context.Background(), "key", true)
	if !got {
		t.Fatal("GetBool with cached non-bool should return default true")
	}
	if len(store.calls) != 1 {
		t.Fatalf("store calls=%d want=1 (second call must use cache)", len(store.calls))
	}
}

// The default of an allowlist is "everybody": a failing query must not turn
// the list off.
func TestCache_KeepsTheLastKnownValueWhenTheStoreFails(t *testing.T) {
	ctx := context.Background()
	store := &fakeCacheStore{values: map[string]string{"ip_allowlist": "10.0.0.0/8"}}
	cache := NewCache(store)
	if err := cache.Preload(ctx, "ip_allowlist"); err != nil {
		t.Fatalf("Preload: %v", err)
	}
	expire(cache, "ip_allowlist")
	store.err = errors.New("connection lost")
	if got := cache.GetString(ctx, "ip_allowlist", ""); got != "10.0.0.0/8" {
		t.Fatalf("store down: %q want the last known value", got)
	}
	store.err = ErrNotFound
	if got := cache.GetString(ctx, "ip_allowlist", ""); got != "" {
		t.Fatalf("setting removed: %q want the default", got)
	}
}

func TestCache_PreloadReportsAnUnreadableStore(t *testing.T) {
	store := &fakeCacheStore{err: ErrNotFound}
	if err := NewCache(store).Preload(context.Background(), "ip_allowlist"); err != nil {
		t.Fatalf("missing setting: %v", err)
	}
	store.err = errors.New("boom")
	if err := NewCache(store).Preload(context.Background(), "ip_allowlist"); err == nil {
		t.Fatal("an unreadable store was accepted at startup")
	}
}

// expire makes the next read query the store.
func expire(c *Cache, key string) {
	entry := c.vals[key]
	entry.expires = time.Time{}
	c.vals[key] = entry
}

// An administrator who just restricted access must not find the old rule in force
// because the database failed before anyone read the new one.
func TestCache_AWrittenValueIsTheLastKnownOne(t *testing.T) {
	ctx := context.Background()
	store := &fakeCacheStore{values: map[string]string{"ip_allowlist": "0.0.0.0/0"}}
	cache := NewCache(store)
	if err := cache.Preload(ctx, "ip_allowlist"); err != nil {
		t.Fatalf("Preload: %v", err)
	}
	h := NewHandler(&mockSettingsStore{}, cache)
	rr := httptest.NewRecorder()
	h.Update(rr, httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings",
		strings.NewReader(`{"ip_allowlist":"10.0.0.0/8","country_allowlist":"TR"}`)))
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status=%d", rr.Code)
	}
	store.err = errors.New("connection lost")
	if got := cache.GetString(ctx, "ip_allowlist", ""); got != "10.0.0.0/8" {
		t.Errorf("ip_allowlist=%q want the value just written", got)
	}
	if got := cache.GetString(ctx, "country_allowlist", ""); got != "TR" {
		t.Errorf("country_allowlist=%q want the value just written, it never had one before", got)
	}
}

// slowStore runs during() between reading a value and returning it.
type slowStore struct {
	value  string
	during func()
}

func (s *slowStore) Get(context.Context, string) (string, error) {
	value := s.value
	if s.during != nil {
		s.during()
	}
	return value, nil
}

func TestCache_AQueryFromBeforeTheWriteDoesNotBringTheOldValueBack(t *testing.T) {
	ctx := context.Background()
	store := &slowStore{value: "old"}
	cache := NewCache(store)
	store.during = func() {
		store.during = nil
		store.value = "new"
		cache.Written("ip_allowlist", "new")
	}
	if got := cache.GetString(ctx, "ip_allowlist", ""); got != "new" {
		t.Errorf("the overtaken query itself returned %q, want new", got)
	}
	if got := cache.GetString(ctx, "ip_allowlist", ""); got != "new" {
		t.Errorf("value=%q want new", got)
	}
}

// overtakenStore keeps the answer to the first write back until the second write is
// finished, like a slow database connection can. The time limit is for a handler
// that does not start the second write before the first one is done.
type overtakenStore struct {
	mockSettingsStore
	mu            sync.Mutex
	stored        string
	firstStored   chan struct{}
	secondWritten chan struct{}
}

func (s *overtakenStore) Set(_ context.Context, _, value string) (string, error) {
	s.mu.Lock()
	before := s.stored
	s.stored = value
	s.mu.Unlock()
	if before == "" {
		close(s.firstStored)
		select {
		case <-s.secondWritten:
		case <-time.After(300 * time.Millisecond):
		}
	}
	return before, nil
}

func TestUpdate_ConcurrentWritesLeaveTheStoredValueInTheCache(t *testing.T) {
	store := &overtakenStore{firstStored: make(chan struct{}), secondWritten: make(chan struct{})}
	cache := NewCache(&fakeCacheStore{err: errors.New("connection lost")})
	h := NewHandler(store, cache)
	update := func(value string) {
		rr := httptest.NewRecorder()
		h.Update(rr, httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings", strings.NewReader(`{"ip_allowlist":"`+value+`"}`)))
		if rr.Code != http.StatusNoContent {
			t.Errorf("%s: status=%d", value, rr.Code)
		}
	}
	var first sync.WaitGroup
	first.Add(1)
	go func() {
		defer first.Done()
		update("10.0.0.0/8")
	}()
	<-store.firstStored
	update("192.0.2.0/24")
	close(store.secondWritten)
	first.Wait()
	if got := cache.GetString(context.Background(), "ip_allowlist", ""); got != store.stored {
		t.Errorf("cache=%q store=%q", got, store.stored)
	}
}
