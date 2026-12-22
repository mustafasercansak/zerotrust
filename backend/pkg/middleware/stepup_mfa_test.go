package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/auth"
)

type mockMFAChecker struct {
	enabled    bool
	enabledErr error
	valid      bool
}

func (m *mockMFAChecker) IsEnabled(ctx context.Context, userID string) (bool, error) {
	return m.enabled, m.enabledErr
}

func (m *mockMFAChecker) Validate(ctx context.Context, userID, code string) bool {
	return m.valid && code != ""
}

func (m *mockMFAChecker) ValidateStepUp(ctx context.Context, userID, code string) bool {
	return m.valid && code != ""
}

func (m *mockMFAChecker) Setup(ctx context.Context, userID string, _ int64, email, currentCode string) (string, string, []string, error) {
	return "", "", nil, nil
}

func (m *mockMFAChecker) VerifyAndEnable(ctx context.Context, userID string, _ int64, code, candidate string) error {
	return nil
}

// everySession treats every refresh cookie as that of a live session.
type everySession struct{}

func (everySession) IsLive(context.Context, string, string, string) (bool, error) { return true, nil }

func browserRequest(ctx context.Context) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "rt"})
	return req
}

func TestRequireRecentMFA_BruteForceLimit(t *testing.T) {
	mr, _ := miniredis.Run()
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	claims := &auth.Claims{UserID: "user1", LoginID: "login1"}
	ctx := context.WithValue(context.Background(), ClaimsKey, claims)

	// MFA enabled, but the supplied code is always wrong.
	mfa := &mockMFAChecker{enabled: true, valid: false}
	handler := RequireRecentMFA(mfa, rdb, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	send := func(code string) int {
		req := browserRequest(ctx)
		req.Header.Set("X-MFA-Code", code)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	// First stepUpMaxFailedAttempts wrong codes return 403 (mfa_required).
	for i := 0; i < stepUpMaxFailedAttempts; i++ {
		if got := send("000000"); got != http.StatusForbidden {
			t.Fatalf("attempt %d: expected 403, got %d", i+1, got)
		}
	}

	// The next attempt is blocked with 429.
	if got := send("000000"); got != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after exceeding attempts, got %d", got)
	}
}

func TestRequireRecentMFA_SuccessResetsBruteForceCounter(t *testing.T) {
	mr, _ := miniredis.Run()
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	claims := &auth.Claims{UserID: "user1", LoginID: "login1"}
	ctx := context.WithValue(context.Background(), ClaimsKey, claims)

	mfa := &mockMFAChecker{enabled: true, valid: false}
	handler := RequireRecentMFA(mfa, rdb, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	send := func(code string) int {
		req := browserRequest(ctx)
		req.Header.Set("X-MFA-Code", code)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	// Accrue a few failures (below the limit).
	for i := 0; i < stepUpMaxFailedAttempts-1; i++ {
		send("000000")
	}

	// A valid code succeeds and clears the counter.
	mfa.valid = true
	if got := send("123456"); got != http.StatusOK {
		t.Fatalf("expected 200 for valid code, got %d", got)
	}
	if mr.Exists(stepUpAttemptsKey("user1")) {
		t.Fatal("expected failure counter to be cleared after success")
	}
}

func TestMarkRecentMFA(t *testing.T) {
	mr, _ := miniredis.Run()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	err := MarkRecentMFA(context.Background(), nil, &auth.Claims{UserID: "user1", LoginID: "login1"}, time.Minute)
	if err == nil {
		t.Error("expected err for nil rdb")
	}
	err = MarkRecentMFA(context.Background(), rdb, &auth.Claims{LoginID: "login1"}, time.Minute)
	if err == nil {
		t.Error("expected err for empty user")
	}
	err = MarkRecentMFA(context.Background(), rdb, &auth.Claims{UserID: "user1", LoginID: "login1"}, 0)
	if err != nil {
		t.Error("expected success for 0 window")
	}
}

func TestRequireRecentMFA(t *testing.T) {
	mr, _ := miniredis.Run()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	mfa := &mockMFAChecker{enabled: true, valid: true}
	handler := RequireRecentMFA(mfa, rdb, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Missing claims
	req1 := httptest.NewRequest("GET", "/", nil)
	rr1 := httptest.NewRecorder()
	handler.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rr1.Code)
	}

	claims := &auth.Claims{UserID: "user1", LoginID: "login1"}
	ctx := context.WithValue(context.Background(), ClaimsKey, claims)

	// MFA disabled
	mfaDisabled := &mockMFAChecker{enabled: false}
	handlerDisabled := RequireRecentMFA(mfaDisabled, rdb, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req2 := browserRequest(ctx)
	rr2 := httptest.NewRecorder()
	handlerDisabled.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusForbidden {
		t.Errorf("expected 403 when mfa required, got %d", rr2.Code)
	}

	// Missing code
	req4 := browserRequest(ctx)
	rr4 := httptest.NewRecorder()
	handler.ServeHTTP(rr4, req4)
	if rr4.Code != http.StatusForbidden {
		t.Errorf("expected 403 for missing code, got %d", rr4.Code)
	}

	// Valid code
	req5 := browserRequest(ctx)
	req5.Header.Set("X-MFA-Code", "123456")
	rr5 := httptest.NewRecorder()
	handler.ServeHTTP(rr5, req5)
	if rr5.Code != http.StatusOK {
		t.Errorf("expected 200 for valid code, got %d", rr5.Code)
	}

	// Try again without code (should pass via recent MFA marker)
	req6 := browserRequest(ctx)
	rr6 := httptest.NewRecorder()
	handler.ServeHTTP(rr6, req6)
	if rr6.Code != http.StatusOK {
		t.Errorf("expected 200 for recent MFA, got %d", rr6.Code)
	}
}

func TestRequireRecentMFA_EdgeCases(t *testing.T) {
	mr, _ := miniredis.Run()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	defer mr.Close()

	claims := &auth.Claims{UserID: "user1", LoginID: "login1"}
	ctx := context.WithValue(context.Background(), ClaimsKey, claims)

	// 1. MFA checker is nil
	handlerNilMFA := RequireRecentMFA(nil, rdb, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req1 := browserRequest(ctx)
	rr1 := httptest.NewRecorder()
	handlerNilMFA.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when MFA checker is nil, got %d", rr1.Code)
	}

	// 2. Redis client is nil
	mfa := &mockMFAChecker{enabled: true, valid: true}
	handlerNilRdb := RequireRecentMFA(mfa, nil, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req2 := browserRequest(ctx)
	rr2 := httptest.NewRecorder()
	handlerNilRdb.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503 when redis is nil, got %d", rr2.Code)
	}

	// 3. Redis error during marking
	badRdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:23456"}) // invalid port to cause connection error
	handlerBadRdb := RequireRecentMFA(mfa, badRdb, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req3 := browserRequest(ctx)
	req3.Header.Set("X-MFA-Code", "123456")
	rr3 := httptest.NewRecorder()
	handlerBadRdb.ServeHTTP(rr3, req3)
	if rr3.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 when marking MFA fails, got %d", rr3.Code)
	}
}

// TestRequireRecentMFAIfEnabled covers the conditional step-up variant (#81):
// users without MFA pass through (first-time enrollment stays possible), while
// users with MFA enabled must present a recent proof or a live code.
func TestRequireRecentMFAIfEnabled(t *testing.T) {
	mr, _ := miniredis.Run()
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	claims := &auth.Claims{UserID: "user1", LoginID: "login1"}
	ctx := context.WithValue(context.Background(), ClaimsKey, claims)

	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	send := func(handler http.Handler) int {
		req := browserRequest(ctx)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr.Code
	}

	// MFA disabled → passes through even without any proof.
	disabled := RequireRecentMFAIfEnabled(&mockMFAChecker{enabled: false}, rdb, everySession{}, 0)(ok)
	if got := send(disabled); got != http.StatusOK {
		t.Errorf("MFA-disabled user must pass through, got %d", got)
	}

	// MFA enabled, no proof and no X-MFA-Code → 403 mfa_required.
	enabled := RequireRecentMFAIfEnabled(&mockMFAChecker{enabled: true, valid: true}, rdb, everySession{}, 0)(ok)
	if got := send(enabled); got != http.StatusForbidden {
		t.Errorf("MFA-enabled user without proof must get 403, got %d", got)
	}
}

type passkeyOwners map[string]bool

func (p passkeyOwners) HasCredentials(_ context.Context, userID string) (bool, error) {
	return p[userID], nil
}

type brokenPasskeys struct{}

func (brokenPasskeys) HasCredentials(context.Context, string) (bool, error) {
	return false, errors.New("database down")
}

// A failed lookup must stop the request: whoever has a factor would otherwise be
// treated like someone without one.
func TestStepUp_UnknownFactorsRefuseTheRequest(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	defer rdb.Close()
	broken := &mockMFAChecker{enabledErr: errors.New("database down")}
	found := &mockMFAChecker{enabled: true}

	for name, tc := range map[string]struct {
		factors auth.MFAChecker
		want    int
	}{
		"TOTP unknown":                 {StepUpFactors(broken, passkeyOwners{}), http.StatusServiceUnavailable},
		"passkeys unknown":             {StepUpFactors(nil, brokenPasskeys{}), http.StatusServiceUnavailable},
		"TOTP found, passkeys unknown": {StepUpFactors(found, brokenPasskeys{}), http.StatusForbidden},
		"TOTP unknown, passkey found":  {StepUpFactors(broken, passkeyOwners{"user1": true}), http.StatusForbidden},
	} {
		for kind, mw := range map[string]func(http.Handler) http.Handler{
			"always":     RequireRecentMFA(tc.factors, rdb, everySession{}, 0),
			"if enabled": RequireRecentMFAIfEnabled(tc.factors, rdb, everySession{}, 0),
		} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				called := false
				ctx := context.WithValue(context.Background(), ClaimsKey, &auth.Claims{UserID: "user1", LoginID: "login1"})
				req := browserRequest(ctx)
				rr := httptest.NewRecorder()
				mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(rr, req)
				if called || rr.Code != tc.want {
					t.Errorf("status=%d called=%v want %d and no call", rr.Code, called, tc.want)
				}
			})
		}
	}
}

// A passkey is a second factor: its owner must confirm sensitive actions with
// it, and is not locked out of them for lack of a TOTP app.
func TestStepUpFactors_PasskeyCounts(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	status := func(mw func(http.Handler) http.Handler, userID string) int {
		ctx := context.WithValue(context.Background(), ClaimsKey, &auth.Claims{UserID: userID, LoginID: "login-" + userID})
		req := browserRequest(ctx)
		rr := httptest.NewRecorder()
		mw(ok).ServeHTTP(rr, req)
		return rr.Code
	}

	passkeys := passkeyOwners{"passkey-user": true}
	for name, totp := range map[string]auth.MFAChecker{"TOTP available": &mockMFAChecker{}, "TOTP disabled": nil} {
		t.Run(name, func(t *testing.T) {
			mr.FlushAll()
			factors := StepUpFactors(totp, passkeys)
			always := RequireRecentMFA(factors, rdb, everySession{}, 0)
			ifEnabled := RequireRecentMFAIfEnabled(factors, rdb, everySession{}, 0)

			if got := status(ifEnabled, "passkey-user"); got != http.StatusForbidden {
				t.Errorf("passkey owner without a recent proof: status=%d want 403", got)
			}
			if got := status(ifEnabled, "no-factor"); got != http.StatusOK {
				t.Errorf("user without any factor: status=%d want 200", got)
			}
			if got := status(always, "no-factor"); got != http.StatusForbidden {
				t.Errorf("mandatory step-up without any factor: status=%d want 403", got)
			}
			if err := MarkRecentMFA(context.Background(), rdb, &auth.Claims{UserID: "passkey-user", LoginID: "login-passkey-user"}, 0); err != nil {
				t.Fatal(err)
			}
			if got := status(always, "passkey-user"); got != http.StatusOK {
				t.Errorf("passkey owner with a recent proof: status=%d want 200", got)
			}
		})
	}
}

// The proof belongs to the login: another session of the same user has none, and a
// refreshed token of the same login keeps it.
func TestRequireRecentMFA_ProofBelongsToTheLogin(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	mfa := &mockMFAChecker{enabled: true, valid: true}
	handler := RequireRecentMFA(mfa, rdb, everySession{}, 0)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	send := func(claims *auth.Claims, code string) int {
		req := browserRequest(context.Background())
		if code != "" {
			req.Header.Set("X-MFA-Code", code)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req.WithContext(context.WithValue(req.Context(), ClaimsKey, claims)))
		return rr.Code
	}
	if code := send(&auth.Claims{UserID: "user1"}, "123456"); code != http.StatusUnauthorized {
		t.Errorf("token without a login ID: status=%d want 401", code)
	}
	if code := send(&auth.Claims{UserID: "user1", LoginID: "one"}, "123456"); code != http.StatusOK {
		t.Fatalf("valid code: status=%d", code)
	}
	if code := send(&auth.Claims{UserID: "user1", LoginID: "one", Email: "refreshed"}, ""); code != http.StatusOK {
		t.Errorf("after a refresh: status=%d want 200", code)
	}
	for _, other := range []*auth.Claims{{UserID: "user1", LoginID: "two"}, {UserID: "user2", LoginID: "one"}} {
		if code := send(other, ""); code != http.StatusForbidden {
			t.Errorf("%s/%s: status=%d want 403", other.UserID, other.LoginID, code)
		}
	}
}

type sessionsFunc func(userID, loginID, hash string) (bool, error)

func (f sessionsFunc) IsLive(_ context.Context, userID, loginID, hash string) (bool, error) {
	return f(userID, loginID, hash)
}

// A proof and an access token are not enough: a sensitive action also needs the
// refresh cookie of a session that is still alive.
func TestStepUp_NeedsTheLiveSession(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	defer rdb.Close()
	claims := &auth.Claims{UserID: "user1", LoginID: "login1"}
	if err := MarkRecentMFA(context.Background(), rdb, claims, 0); err != nil {
		t.Fatal(err)
	}
	live := sessionsFunc(func(userID, loginID, hash string) (bool, error) {
		return userID == "user1" && loginID == "login1" && hash == auth.HashRefreshToken("rt"), nil
	})
	ended := sessionsFunc(func(string, string, string) (bool, error) { return false, nil })
	broken := sessionsFunc(func(string, string, string) (bool, error) { return false, errors.New("database down") })
	mfa := &mockMFAChecker{enabled: true, valid: true}

	for name, tc := range map[string]struct {
		sessions LiveSessions
		cookie   string
		want     int
	}{
		"live session":         {live, "rt", http.StatusOK},
		"no refresh cookie":    {live, "", http.StatusUnauthorized},
		"cookie of another":    {live, "other", http.StatusUnauthorized},
		"session ended":        {ended, "rt", http.StatusUnauthorized},
		"session not readable": {broken, "rt", http.StatusServiceUnavailable},
		"no session store":     {nil, "rt", http.StatusServiceUnavailable},
	} {
		for kind, mw := range map[string]func(http.Handler) http.Handler{
			"always":     RequireRecentMFA(mfa, rdb, tc.sessions, 0),
			"if enabled": RequireRecentMFAIfEnabled(mfa, rdb, tc.sessions, 0),
			"new proof":  RequireLiveSession(tc.sessions),
		} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/", nil)
				req.Header.Set("X-MFA-Code", "123456")
				if tc.cookie != "" {
					req.AddCookie(&http.Cookie{Name: "refresh_token", Value: tc.cookie})
				}
				called := false
				rr := httptest.NewRecorder()
				mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).
					ServeHTTP(rr, req.WithContext(context.WithValue(req.Context(), ClaimsKey, claims)))
				if rr.Code != tc.want || called != (tc.want == http.StatusOK) {
					t.Errorf("status=%d called=%v want %d", rr.Code, called, tc.want)
				}
			})
		}
	}

	rr := httptest.NewRecorder()
	RequireLiveSession(live)(http.NotFoundHandler()).ServeHTTP(rr, browserRequest(context.Background()))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("no access token: status=%d want 401", rr.Code)
	}
}
