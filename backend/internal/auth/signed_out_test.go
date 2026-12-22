package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zerotrust/backend/internal/user"
)

// resetDuringLogin signs the user out everywhere while the password is checked,
// like a password reset that finishes at that moment.
type resetDuringLogin struct{ waLoginUserReader }

func (r *resetDuringLogin) CheckPassword(_, _ string) bool {
	now := time.Now()
	changed := *r.u
	changed.SessionsRevokedAt = &now
	r.u = &changed
	return true
}

func TestLogin_OldPasswordDoesNotOutliveAReset(t *testing.T) {
	svc, _ := newLockoutService(t)
	svc.users = &resetDuringLogin{waLoginUserReader{u: &user.User{ID: "u1", Email: "user@example.com", IsActive: true}}}
	if err := tryLogin(svc, "old", "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err=%v want ErrInvalidCredentials", err)
	}
}

// A login that waits for its second factor began with the old password.
func TestMFAChallenge_PendingLoginEndsWithTheSignOut(t *testing.T) {
	svc := newSecondFactorService(t, &testMFAChecker{valid: true})
	token := passPasswordStep(t, svc)
	u, err := svc.users.FindByID(context.Background(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	u.SessionsRevokedAt = &now
	if _, err := svc.MFAChallenge(context.Background(), token, "123456"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("pending login: err=%v want ErrInvalidCredentials", err)
	}

	earlier := now.Add(-time.Second)
	u.SessionsRevokedAt = &earlier
	if pair, err := svc.MFAChallenge(context.Background(), passPasswordStep(t, svc), "123456"); err != nil || pair == nil {
		t.Fatalf("a login begun after the sign-out: pair=%v err=%v", pair, err)
	}
}

// A refresh that runs while everything is revoked can create a session that the
// revocation does not see.
func TestRefreshTokens_SessionFromBeforeTheSignOutIsRefused(t *testing.T) {
	now := time.Now()
	signedOut := now.Add(-time.Minute)
	u := &user.User{ID: "u1", Email: "u1@example.com", Locale: "en", IsActive: true, SessionsRevokedAt: &signedOut}
	for name, tc := range map[string]struct {
		signedIn time.Time
		want     error
	}{
		"before": {signedOut.Add(-time.Hour), ErrInvalidToken},
		"after":  {signedOut.Add(time.Second), nil},
	} {
		t.Run(name, func(t *testing.T) {
			store := &testSessionStore{rotateUserID: "u1", rotateLastActive: now, rotateExpiresAt: now.Add(time.Hour), rotateAuthenticatedAt: tc.signedIn}
			svc := newRefreshPolicyService(t, u, store, nil)
			if _, err := svc.RefreshTokens(context.Background(), "rt", "127.0.0.1", "ua", nil); !errors.Is(err, tc.want) {
				t.Errorf("err=%v want %v", err, tc.want)
			}
		})
	}
}
