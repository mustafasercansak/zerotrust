package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zerotrust/backend/internal/user"
)

// Refreshing renews the token, not the sign-in: auth_time and the end of the
// session must stay what they were.
func TestRefreshTokens_KeepsSignInTimeAndSessionEnd(t *testing.T) {
	signedIn := time.Now().Add(-90 * time.Minute)
	end := time.Now().Add(30 * time.Hour)
	store := &testSessionStore{
		rotateUserID: "u1", rotateLastActive: time.Now(), rotateExpiresAt: end, rotateAuthenticatedAt: signedIn,
	}
	svc := newRefreshPolicyService(t, &user.User{ID: "u1", Email: "u1@example.com", IsActive: true}, store, nil)

	pair, err := svc.RefreshTokens(context.Background(), "refresh", "127.0.0.1", "ua", nil)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	claims, err := ValidateAccessToken(svc.ks, pair.AccessToken)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if got := claims.AuthenticatedAt(); got.Unix() != signedIn.Unix() {
		t.Errorf("sign-in time=%v, want %v", got, signedIn)
	}
	if !pair.SessionExpiresAt.Equal(end) {
		t.Errorf("session end=%v, want %v", pair.SessionExpiresAt, end)
	}
}

func TestAuthenticatedAt_OldTokensFallBackToTheIssueTime(t *testing.T) {
	if got := (&Claims{}).AuthenticatedAt(); !got.IsZero() {
		t.Errorf("claims without any time: %v", got)
	}
}

// session_absolute_timeout_seconds allows up to 48 hours; a browser that drops
// the cookie after 8 hours ends the session early.
func TestWriteCookies_LiveAsLongAsTheSession(t *testing.T) {
	h := NewHandler(&fakeAuthService{}, nil, nil, false, false, nil, "", nil)
	for _, lifetime := range []time.Duration{30 * time.Minute, 48 * time.Hour} {
		rr := httptest.NewRecorder()
		h.writeCookies(rr, httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil),
			&TokenPair{AccessToken: "at", RefreshToken: "rt", SessionExpiresAt: time.Now().Add(lifetime)})
		seen := 0
		for _, c := range rr.Result().Cookies() {
			if c.Name != "refresh_token" && c.Name != "csrf_token" {
				continue
			}
			seen++
			if diff := c.MaxAge - int(lifetime.Seconds()); diff < -2 || diff > 2 {
				t.Errorf("%s lives %d s, the session %v", c.Name, c.MaxAge, lifetime)
			}
		}
		if seen != 2 {
			t.Errorf("found %d of the 2 session cookies", seen)
		}
	}
}
