package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/zerotrust/backend/internal/user"
)

// generationStore refuses a session of an outdated generation, like the real
// store does in its transaction.
type generationStore struct {
	logoutSessionStore
	current func() int64
}

func (s *generationStore) Create(ctx context.Context, created NewSession) error {
	if created.Generation != s.current() {
		return user.ErrSignedOut
	}
	return s.logoutSessionStore.Create(ctx, created)
}

// resetDuringLogin signs the user out everywhere while the password is checked,
// like a password reset that finishes at that moment.
type resetDuringLogin struct{ waLoginUserReader }

func (r *resetDuringLogin) CheckPassword(_, _ string) bool {
	changed := *r.u
	changed.AuthGeneration++
	r.u = &changed
	return true
}

func TestLogin_OldPasswordDoesNotOutliveAReset(t *testing.T) {
	svc, _ := newLockoutService(t)
	users := &resetDuringLogin{waLoginUserReader{u: &user.User{ID: "u1", Email: "user@example.com", IsActive: true}}}
	svc.users = users
	svc.sessions = &generationStore{current: func() int64 { return users.u.AuthGeneration }}
	if err := tryLogin(svc, "old", "192.0.2.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err=%v want ErrInvalidCredentials", err)
	}
}

func signOutEverywhere(t *testing.T, svc *Service) {
	t.Helper()
	u, err := svc.users.FindByID(context.Background(), "u1")
	if err != nil {
		t.Fatal(err)
	}
	u.AuthGeneration++
}

// A login that waits for its second factor began with the old password.
func TestMFAChallenge_PendingLoginEndsWithTheSignOut(t *testing.T) {
	svc := newSecondFactorService(t, &testMFAChecker{valid: true})
	token := passPasswordStep(t, svc)
	signOutEverywhere(t, svc)
	if _, err := svc.MFAChallenge(context.Background(), token, "123456"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("pending login: err=%v want ErrInvalidCredentials", err)
	}
	// Not a second later: the new password counts at once.
	if pair, err := svc.MFAChallenge(context.Background(), passPasswordStep(t, svc), "123456"); err != nil || pair == nil {
		t.Fatalf("a login begun after the sign-out: pair=%v err=%v", pair, err)
	}
}

func TestWebAuthnLoginFinish_PendingLoginEndsWithTheSignOut(t *testing.T) {
	verifier := &fakeWebAuthnVerifier{hasCreds: true}
	svc, _ := newWebAuthnTestService(t, verifier)
	token := passPasswordStep(t, svc)
	signOutEverywhere(t, svc)
	if _, err := svc.WebAuthnLoginFinish(context.Background(), token, []byte("{}")); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("pending login: err=%v want ErrInvalidCredentials", err)
	}
	if verifier.finishCalls != 0 {
		t.Error("the assertion was used although the login was over")
	}
}

type countingMFAChecker struct {
	testAnomalyMFAChecker
	setups int
}

func (c *countingMFAChecker) Setup(ctx context.Context, userID string, generation int64, email, code string) (string, string, []string, error) {
	c.setups++
	return c.testAnomalyMFAChecker.Setup(ctx, userID, generation, email, code)
}

// Whoever began the login with the old password must not choose the second factor
// of the account after the reset.
func TestMFAEnroll_PendingLoginChangesNothingAfterTheSignOut(t *testing.T) {
	ctx := context.Background()
	svc, mail := newEnrollmentService(t)
	checker := &countingMFAChecker{}
	svc.mfa = checker

	token, code := startEnrollment(t, svc, mail)
	signOutEverywhere(t, svc)
	if _, err := svc.MFAEnroll(ctx, token, code); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("enroll: err=%v want ErrInvalidCredentials", err)
	}
	if checker.setups != 0 {
		t.Error("a TOTP secret was stored for a login that was over")
	}

	token, code = startEnrollment(t, svc, mail)
	if _, err := svc.MFAEnroll(ctx, token, code); err != nil {
		t.Fatalf("enroll after the sign-out: %v", err)
	}
	signOutEverywhere(t, svc)
	if _, err := svc.MFAChallenge(ctx, token, "123456"); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("challenge: err=%v want ErrInvalidCredentials", err)
	}
	if len(checker.verified) != 0 {
		t.Error("the factor was activated for a login that was over")
	}
}

// signedOutMFAChecker is a store that notices the sign-out itself, because it came
// after the pending login was checked.
type signedOutMFAChecker struct{ testAnomalyMFAChecker }

func (c *signedOutMFAChecker) VerifyAndEnable(context.Context, string, int64, string, string) error {
	return user.ErrSignedOut
}

func TestMFAChallenge_SignOutDuringTheActivationIsNotAWrongCode(t *testing.T) {
	ctx := context.Background()
	svc, mail := newEnrollmentService(t)
	svc.mfa = &signedOutMFAChecker{}
	for i := 0; i < 6; i++ {
		token, code := startEnrollment(t, svc, mail)
		if _, err := svc.MFAEnroll(ctx, token, code); err != nil {
			t.Fatalf("enroll %d: %v", i+1, err)
		}
		if _, err := svc.MFAChallenge(ctx, token, "123456"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("challenge %d: err=%v want ErrInvalidCredentials, never a lock", i+1, err)
		}
	}
}

// An access token lives a minute; a stolen one must not last until then.
func TestEvaluateAccess_AccessTokenEndsWithTheSignOut(t *testing.T) {
	ctx := context.Background()
	svc, _ := newLockoutService(t)
	access := func(pair *TokenPair) error {
		claims, err := ValidateAccessToken(svc.ks, pair.AccessToken)
		if err != nil {
			t.Fatalf("token: %v", err)
		}
		return svc.EvaluateAccess(ctx, claims, "192.0.2.1", "ua", nil)
	}
	login := func() *TokenPair {
		res, err := svc.Login(ctx, "user@example.com", "right", "192.0.2.1", "ua", nil)
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		return res.Pair
	}

	before := login()
	if err := access(before); err != nil {
		t.Fatalf("before the sign-out: %v", err)
	}
	signOutEverywhere(t, svc)
	if err := access(before); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("after the sign-out: err=%v want ErrInvalidToken", err)
	}
	if err := access(login()); err != nil {
		t.Errorf("a new login in the same second: %v", err)
	}
}

func TestRefreshTokens_SessionFromBeforeTheSignOutIsRefused(t *testing.T) {
	now := time.Now()
	u := &user.User{ID: "u1", Email: "u1@example.com", Locale: "en", IsActive: true, AuthGeneration: 3}
	for name, tc := range map[string]struct {
		generation int64
		want       error
	}{
		"before": {2, ErrInvalidToken},
		"after":  {3, nil},
	} {
		t.Run(name, func(t *testing.T) {
			store := &testSessionStore{
				rotateUserID: "u1", rotateLastActive: now, rotateExpiresAt: now.Add(time.Hour), rotateGeneration: tc.generation,
			}
			svc := newRefreshPolicyService(t, u, store, nil)
			if _, err := svc.RefreshTokens(context.Background(), "rt", "127.0.0.1", "ua", nil); !errors.Is(err, tc.want) {
				t.Errorf("err=%v want %v", err, tc.want)
			}
		})
	}
}

// The step-up proof and the consent of an OIDC client are bound to the login ID.
// The access token lives one minute, so both would be lost if a refresh changed it.
func TestRefreshTokens_KeepsTheLogin(t *testing.T) {
	store := &testSessionStore{
		rotateUserID: "u1", rotateLastActive: time.Now(), rotateExpiresAt: time.Now().Add(time.Hour), rotateGeneration: 4,
	}
	svc := newRefreshPolicyService(t, &user.User{ID: "u1", Email: "u1@example.com", IsActive: true, AuthGeneration: 4}, store, nil)
	pair, err := svc.RefreshTokens(context.Background(), "rt", "127.0.0.1", "ua", nil)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	claims, err := ValidateAccessToken(svc.ks, pair.AccessToken)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if claims.LoginID != "login-1" || claims.Generation != 4 {
		t.Errorf("login=%q generation=%d want login-1 and 4", claims.LoginID, claims.Generation)
	}
}

// The token and the stored session must describe the same login.
func TestLogin_TokenAndSessionAgree(t *testing.T) {
	svc, _ := newLockoutService(t)
	signOutEverywhere(t, svc)
	res, err := svc.Login(context.Background(), "user@example.com", "right", "192.0.2.1", "ua", nil)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	claims, err := ValidateAccessToken(svc.ks, res.Pair.AccessToken)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	stored := svc.sessions.(*logoutSessionStore).created
	if claims.LoginID == "" || claims.LoginID != stored.LoginID || claims.Generation != 1 || stored.Generation != 1 ||
		!claims.AuthenticatedAt().Equal(stored.AuthenticatedAt) {
		t.Errorf("claims: %q %d %v, session: %+v", claims.LoginID, claims.Generation, claims.AuthenticatedAt(), stored)
	}
}
