package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/user"
	"golang.org/x/crypto/bcrypt"
)

// guardSettings answers string settings from a map and defaults the rest.
type guardSettings map[string]string

func (s guardSettings) GetInt(_ context.Context, _ string, def int) int    { return def }
func (s guardSettings) GetBool(_ context.Context, _ string, def bool) bool { return def }
func (s guardSettings) GetString(_ context.Context, key, def string) string {
	if v, ok := s[key]; ok {
		return v
	}
	return def
}

func newSecondFactorService(t *testing.T, mfa MFAChecker) *Service {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	ks, err := LoadOrGenerateKeyStore("", "", AlgEdDSA)
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	u := &user.User{ID: "u1", Email: "user@example.com", IsActive: true}
	return NewService(&waLoginUserReader{u: u}, &logoutSessionStore{}, &testServiceAccountStore{}, rdb, ks, mfa, nil)
}

func passPasswordStep(t *testing.T, svc *Service) string {
	t.Helper()
	res, err := svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil)
	if err != nil {
		t.Fatalf("password step: %v", err)
	}
	return res.MFAPendingToken
}

// Someone who knows the password must not get unlimited guesses at the code:
// the right password alone may not reset the failure counter.
func TestMFAChallenge_WrongCodesLockTheAccount(t *testing.T) {
	ctx := context.Background()
	svc := newSecondFactorService(t, &testMFAChecker{valid: false})

	spare := passPasswordStep(t, svc)
	for i := 0; i < 5; i++ {
		if _, err := svc.MFAChallenge(ctx, passPasswordStep(t, svc), "000000"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("wrong code %d: err=%v want ErrInvalidCredentials", i+1, err)
		}
	}

	var locked *AccountLockedError
	if _, err := svc.Login(ctx, "user@example.com", "pw", "1.2.3.4", "ua", nil); !errors.As(err, &locked) {
		t.Fatalf("login after five wrong codes: err=%v want AccountLockedError", err)
	}
	// A pending login collected beforehand is no way around the lock.
	if _, err := svc.MFAChallenge(ctx, spare, "000000"); !errors.As(err, &locked) {
		t.Fatalf("spare pending login: err=%v want AccountLockedError", err)
	}
}

func TestMFAChallenge_SuccessClearsTheCounter(t *testing.T) {
	ctx := context.Background()
	mfa := &testMFAChecker{valid: false}
	svc := newSecondFactorService(t, mfa)

	for round := 0; round < 2; round++ {
		mfa.valid = false
		for i := 0; i < 4; i++ {
			if _, err := svc.MFAChallenge(ctx, passPasswordStep(t, svc), "000000"); !errors.Is(err, ErrInvalidCredentials) {
				t.Fatalf("wrong code: err=%v", err)
			}
		}
		mfa.valid = true
		if _, err := svc.MFAChallenge(ctx, passPasswordStep(t, svc), "123456"); err != nil {
			t.Fatalf("round %d, right code: %v", round, err)
		}
	}
}

// countingSecretStore records which hashes secrets are compared with.
type countingSecretStore struct {
	record *ServiceAccountRecord
	hashes []string
}

func (s *countingSecretStore) FindByClientID(context.Context, string) (*ServiceAccountRecord, error) {
	if s.record == nil {
		return nil, errors.New("service_account_not_found")
	}
	return s.record, nil
}

func (s *countingSecretStore) CheckSecret(hash, secret string) bool {
	s.hashes = append(s.hashes, hash)
	return hash == "valid-hash" && secret == "valid-secret"
}

func TestClientCredentials_AppliesAddressAllowlist(t *testing.T) {
	store := &countingSecretStore{record: &ServiceAccountRecord{Name: "Bot", ClientSecretHash: "valid-hash", IsActive: true}}
	svc := newClientCredentialsService(t, store)
	svc.settings = guardSettings{"ip_allowlist": "10.0.0.0/8"}

	if _, err := svc.ClientCredentials(context.Background(), "svc_1", "valid-secret", "", "10.1.2.3:4000"); err != nil {
		t.Fatalf("listed address: %v", err)
	}
	if _, err := svc.ClientCredentials(context.Background(), "svc_1", "valid-secret", "", "203.0.113.9:4000"); !errors.Is(err, ErrIPNotAllowed) {
		t.Fatalf("unlisted address: err=%v want ErrIPNotAllowed", err)
	}
}

// Unknown and inactive accounts cost one bcrypt comparison like real ones, so
// the response time does not tell which client IDs exist.
func TestClientCredentials_AlwaysComparesASecret(t *testing.T) {
	stores := map[string]*countingSecretStore{
		"unknown":  {},
		"inactive": {record: &ServiceAccountRecord{ClientSecretHash: "valid-hash"}},
		"active":   {record: &ServiceAccountRecord{ClientSecretHash: "valid-hash", IsActive: true}},
	}
	for name, store := range stores {
		svc := newClientCredentialsService(t, store)
		if _, err := svc.ClientCredentials(context.Background(), "svc_1", "wrong", "", "10.0.0.1:1"); !errors.Is(err, ErrInvalidCredentials) {
			t.Errorf("%s: err=%v want ErrInvalidCredentials", name, err)
		}
		if len(store.hashes) != 1 {
			t.Errorf("%s: secret comparisons=%d want 1", name, len(store.hashes))
			continue
		}
		if name == "unknown" {
			if cost, err := bcrypt.Cost([]byte(store.hashes[0])); err != nil || cost != 12 {
				t.Errorf("placeholder hash cost=%d err=%v want 12, the cost of real service secrets", cost, err)
			}
		}
	}
}

// The access token lives one minute, so the refresh token rotates long before
// the ten-minute step-up window ends. The proof has to follow the session.
func TestRefreshTokens_KeepsRecentStepUpProof(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	store := &testSessionStore{rotateUserID: "u1", rotateLastActive: time.Now(), rotateExpiresAt: time.Now().Add(time.Hour)}
	svc := newRefreshPolicyService(t, &user.User{ID: "u1", Email: "u1@example.com", IsActive: true}, store, nil)
	svc.rdb = rdb

	key := func(refreshToken string) string { return "mfa:recent:u1:" + hashToken(refreshToken) }
	mr.Set(key("old"), "1")
	mr.SetTTL(key("old"), 7*time.Minute)

	pair, err := svc.RefreshTokens(ctx, "old", "1.2.3.4", "ua", nil)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if !mr.Exists(key(pair.RefreshToken)) {
		t.Fatal("the step-up proof was lost when the refresh token rotated")
	}
	if ttl := mr.TTL(key(pair.RefreshToken)); ttl != 7*time.Minute {
		t.Errorf("ttl=%s want 7m: a refresh must not extend the proof", ttl)
	}
	if mr.Exists(key("old")) {
		t.Error("the proof is still attached to the replaced token")
	}

	next, err := svc.RefreshTokens(ctx, "never-confirmed", "1.2.3.4", "ua", nil)
	if err != nil {
		t.Fatalf("refresh without a proof: %v", err)
	}
	if mr.Exists(key(next.RefreshToken)) {
		t.Error("a session without a proof gained one")
	}
}

// The confirmation is still being checked while another tab refreshes the session.
// The proof belongs to the session, not to the token that was just replaced.
func TestMarkRecentMFA_FollowsARefreshThatWasFaster(t *testing.T) {
	ctx := context.Background()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	store := &testSessionStore{rotateUserID: "u1", rotateLastActive: time.Now(), rotateExpiresAt: time.Now().Add(time.Hour)}
	svc := newRefreshPolicyService(t, &user.User{ID: "u1", Email: "u1@example.com", IsActive: true}, store, nil)
	svc.rdb = rdb

	first, err := svc.RefreshTokens(ctx, "old", "1.2.3.4", "ua", nil)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	second, err := svc.RefreshTokens(ctx, first.RefreshToken, "1.2.3.4", "ua", nil)
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if err := MarkRecentMFA(ctx, rdb, "u1", hashToken("old"), time.Minute); err != nil {
		t.Fatalf("mark: %v", err)
	}
	for name, tc := range map[string]struct {
		token string
		want  bool
	}{"replaced": {"old", false}, "in between": {first.RefreshToken, false}, "current": {second.RefreshToken, true}} {
		if got := mr.Exists(RecentMFAKey("u1", hashToken(tc.token))); got != tc.want {
			t.Errorf("%s token confirmed=%v want %v", name, got, tc.want)
		}
	}
}
