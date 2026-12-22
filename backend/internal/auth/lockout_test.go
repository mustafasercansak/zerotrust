package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/user"
)

// passwordUserReader accepts exactly one password.
type passwordUserReader struct{ waLoginUserReader }

func (r *passwordUserReader) CheckPassword(_, password string) bool { return password == "right" }

func newLockoutService(t *testing.T) (*Service, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	ks, err := LoadOrGenerateKeyStore("", "", AlgEdDSA)
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	reader := &passwordUserReader{waLoginUserReader{u: &user.User{ID: "u1", Email: "user@example.com", IsActive: true}}}
	return NewService(reader, &logoutSessionStore{}, &testServiceAccountStore{}, rdb, ks, nil, nil), mr
}

func tryLogin(svc *Service, password, ip string) error {
	_, err := svc.Login(context.Background(), "user@example.com", password, ip, "ua", nil)
	return err
}

func isLocked(err error) bool {
	var locked *AccountLockedError
	return errors.As(err, &locked)
}

func TestLockout_StrangerCannotLockTheOwnerOut(t *testing.T) {
	svc, _ := newLockoutService(t)
	for i := 0; i < 5; i++ {
		_ = tryLogin(svc, "wrong", "203.0.113.9:1000")
	}
	if err := tryLogin(svc, "right", "203.0.113.9:2000"); !isLocked(err) {
		t.Fatalf("attacking address: err=%v want AccountLockedError", err)
	}
	if err := tryLogin(svc, "right", "198.51.100.7:1000"); err != nil {
		t.Fatalf("owner at another address: %v", err)
	}
	// The owner's login must not hand the attacker a fresh set of guesses.
	if err := tryLogin(svc, "right", "203.0.113.9:3000"); !isLocked(err) {
		t.Fatalf("attacking address after the owner signed in: err=%v want AccountLockedError", err)
	}
}

func TestLockout_ManyAddressesStillLockTheAccount(t *testing.T) {
	svc, _ := newLockoutService(t)
	for i := 0; i < 50; i++ {
		_ = tryLogin(svc, "wrong", fmt.Sprintf("203.0.113.%d:1", i+1))
	}
	if err := tryLogin(svc, "right", "198.51.100.7:1"); !isLocked(err) {
		t.Fatalf("after 50 failures from 50 addresses: err=%v want AccountLockedError", err)
	}
	if err := svc.UnlockUser(context.Background(), "user@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := tryLogin(svc, "right", "198.51.100.7:1"); err != nil {
		t.Fatalf("after the admin unlocked the account: %v", err)
	}
}

func TestLockout_UnlockReleasesEveryAddress(t *testing.T) {
	svc, _ := newLockoutService(t)
	for i := 0; i < 5; i++ {
		_ = tryLogin(svc, "wrong", "198.51.100.7:1")
	}
	if err := tryLogin(svc, "right", "198.51.100.7:1"); !isLocked(err) {
		t.Fatalf("err=%v want AccountLockedError", err)
	}
	_ = svc.UnlockUser(context.Background(), "user@example.com")
	if err := tryLogin(svc, "right", "198.51.100.7:1"); err != nil {
		t.Fatalf("after unlock: %v", err)
	}
}

// Typos made days apart must not add up to a lockout.
func TestLockout_OldFailuresAreForgotten(t *testing.T) {
	svc, mr := newLockoutService(t)
	for i := 0; i < 4; i++ {
		_ = tryLogin(svc, "wrong", "198.51.100.7:1")
	}
	mr.FastForward(2 * time.Hour)
	_ = tryLogin(svc, "wrong", "198.51.100.7:1")
	if err := tryLogin(svc, "right", "198.51.100.7:1"); err != nil {
		t.Fatalf("one recent failure locked the account: %v", err)
	}
}

// Anybody can fail often enough to lock the account; that must not keep the owner
// out where they usually sign in.
func TestLockout_AccountLockSparesTheOwnersAddress(t *testing.T) {
	svc, _ := newLockoutService(t)
	const home = "198.51.100.7:1"
	if err := tryLogin(svc, "right", home); err != nil {
		t.Fatalf("first login: %v", err)
	}
	for i := 0; i < 50; i++ {
		_ = tryLogin(svc, "wrong", fmt.Sprintf("203.0.113.%d:1", i+1))
	}
	if err := tryLogin(svc, "right", home); err != nil {
		t.Errorf("owner at the usual address: %v", err)
	}
	if err := tryLogin(svc, "right", "192.0.2.1:1"); !isLocked(err) {
		t.Errorf("unknown address: err=%v want AccountLockedError", err)
	}
	// Its own failures still count there.
	for i := 0; i < 5; i++ {
		_ = tryLogin(svc, "wrong", home)
	}
	if err := tryLogin(svc, "right", home); !isLocked(err) {
		t.Errorf("guessing from the usual address: err=%v want AccountLockedError", err)
	}
}

// beforeCommand runs a function once, before the first command with that name.
type beforeCommand struct {
	name string
	run  func()
}

func (h *beforeCommand) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *beforeCommand) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *beforeCommand) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if h.run != nil && cmd.Name() == h.name {
			run := h.run
			h.run = nil
			run()
		}
		return next(ctx, cmd)
	}
}

// A counter that expires while it is being corrected must not come back below
// zero and without an end: that would give guesses away for free.
func TestLockout_ExpiringCounterDoesNotTurnNegative(t *testing.T) {
	svc, mr := newLockoutService(t)
	const ip = "198.51.100.7:1"
	for i := 0; i < 3; i++ {
		_ = tryLogin(svc, "wrong", ip)
	}
	svc.rdb.AddHook(&beforeCommand{name: "decrby", run: func() { mr.Del(failKey("user@example.com")) }})
	if err := tryLogin(svc, "right", ip); err != nil {
		t.Fatalf("login: %v", err)
	}
	if mr.Exists(failKey("user@example.com")) {
		value, _ := mr.Get(failKey("user@example.com"))
		t.Errorf("account counter=%s ttl=%s want none", value, mr.TTL(failKey("user@example.com")))
	}
}
