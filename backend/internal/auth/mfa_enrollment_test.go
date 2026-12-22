package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/user"
)

func newEnrollmentService(t *testing.T) (*Service, *mockMailer) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	ks, err := LoadOrGenerateKeyStore("", "", AlgEdDSA)
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	u := &user.User{ID: "u1", Email: "user@example.com", IsActive: true}
	svc := NewService(&waLoginUserReader{u: u}, &logoutSessionStore{}, &testServiceAccountStore{}, rdb, ks,
		&testAnomalyMFAChecker{}, &testAnomalySettings{enabled: "true", mfa: 0, block: 100})
	mail := &mockMailer{}
	svc.ConfigureSecurityAnomalies(nil, mail)
	return svc, mail
}

// MFA is demanded because the password alone is not trusted, so the password
// alone must not be enough to choose the second factor.
func TestLogin_ForcedEnrollmentHidesTheSecret(t *testing.T) {
	svc, _ := newEnrollmentService(t)
	res, err := svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if !res.MFARequired || res.MFAPendingToken == "" {
		t.Fatalf("a second factor should be required: %+v", res)
	}
	raw, _ := json.Marshal(res)
	for _, leaked := range []string{"secret", "code1", "url"} { // what the fake Setup returns
		if strings.Contains(string(raw), `"`+leaked+`"`) {
			t.Errorf("the password alone returned %q", leaked)
		}
	}
}

func startEnrollment(t *testing.T, svc *Service, mail *mockMailer) (token, code string) {
	t.Helper()
	res, err := svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	if !res.MFAEnrollmentRequired || res.TOTPEnabled {
		t.Fatalf("enrollment should be required: %+v", res)
	}
	return res.MFAPendingToken, mail.enrollCodes[len(mail.enrollCodes)-1]
}

func otherCode(code string) string {
	if code == "000000" {
		return "111111"
	}
	return "000000"
}

func TestMFAEnroll_EmailedCodeUnlocksTheSetup(t *testing.T) {
	ctx := context.Background()
	svc, mail := newEnrollmentService(t)
	token, code := startEnrollment(t, svc, mail)
	if len(code) != 6 {
		t.Fatalf("code %q should have six digits", code)
	}

	got, err := svc.MFAEnroll(ctx, token, " "+code+" ")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if got.Secret != "secret" || got.URL != "url" || len(got.RecoveryCodes) != 1 {
		t.Errorf("enrollment=%+v", got)
	}
	if _, err := svc.MFAEnroll(ctx, token, code); !errors.Is(err, ErrInvalidCredentials) {
		t.Errorf("the emailed code worked twice: err=%v", err)
	}
}

func TestMFAEnroll_ThenChallengeCompletesTheLogin(t *testing.T) {
	svc, mail := newEnrollmentService(t)
	token, code := startEnrollment(t, svc, mail)
	if _, err := svc.MFAEnroll(context.Background(), token, code); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if pair, err := svc.MFAChallenge(context.Background(), token, "123456"); err != nil || pair == nil {
		t.Fatalf("challenge: pair=%v err=%v", pair, err)
	}
	// Another setup may have replaced the pending secret since it was shown.
	checker := svc.mfa.(*testAnomalyMFAChecker)
	if len(checker.verified) != 1 || checker.verified[0] != TOTPCandidate("secret") {
		t.Errorf("activated candidates=%v want only the one shown in this login", checker.verified)
	}
}

// When the factor lookup fails nobody knows whether the password is enough.
func TestLogin_UnknownFactorsRefuseTheLogin(t *testing.T) {
	down := errors.New("database down")
	login := func(svc *Service) (*LoginResult, error) {
		return svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil)
	}
	svc, _ := newLockoutService(t)
	svc.users = &waLoginUserReader{u: &user.User{ID: "u1", Email: "user@example.com", IsActive: true}}

	svc.mfa = &testAnomalyMFAChecker{enabledErr: down}
	if res, err := login(svc); !errors.Is(err, down) {
		t.Errorf("TOTP lookup failed: res=%+v err=%v want the lookup error", res, err)
	}
	svc.mfa = nil
	svc.ConfigureWebAuthn(&fakeWebAuthnVerifier{hasCredsErr: down})
	if res, err := login(svc); !errors.Is(err, down) {
		t.Errorf("passkey lookup failed: res=%+v err=%v want the lookup error", res, err)
	}
}

// Required MFA must not vanish because TOTP is switched off.
func TestLogin_RequiredMFAWithoutTOTPModule(t *testing.T) {
	svc, _ := newEnrollmentService(t)
	svc.mfa = nil
	res, err := svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil)
	if !errors.Is(err, ErrMFAEnrollmentUnavailable) {
		t.Fatalf("no factor: res=%+v err=%v want ErrMFAEnrollmentUnavailable", res, err)
	}
	svc.ConfigureWebAuthn(&fakeWebAuthnVerifier{hasCreds: true})
	res, err = svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil)
	if err != nil || !res.MFARequired || !res.WebAuthnEnabled {
		t.Fatalf("a passkey should satisfy the requirement: res=%+v err=%v", res, err)
	}
}

// The email step cannot be skipped by going straight to the challenge. The fake
// checker accepts every TOTP code, so only the pending state can refuse this.
func TestMFAChallenge_RefusesPendingEnrollment(t *testing.T) {
	svc, mail := newEnrollmentService(t)
	token, _ := startEnrollment(t, svc, mail)
	if _, err := svc.MFAChallenge(context.Background(), token, "123456"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("err=%v want ErrInvalidCredentials", err)
	}
}

func TestMFAEnroll_WrongCodesEndTheLoginAndLockTheAccount(t *testing.T) {
	ctx := context.Background()
	svc, mail := newEnrollmentService(t)
	spare, spareCode := startEnrollment(t, svc, mail)

	for i := 0; i < 5; i++ {
		token, code := startEnrollment(t, svc, mail)
		if _, err := svc.MFAEnroll(ctx, token, otherCode(code)); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("wrong code: err=%v", err)
		}
		if _, err := svc.MFAEnroll(ctx, token, code); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("a second guess was allowed: err=%v", err)
		}
	}
	var locked *AccountLockedError
	if _, err := svc.MFAEnroll(ctx, spare, spareCode); !errors.As(err, &locked) {
		t.Fatalf("after five wrong codes: err=%v want AccountLockedError", err)
	}
}

func TestMFAEnroll_RefusesAnOrdinaryPendingLogin(t *testing.T) {
	svc := newSecondFactorService(t, &testMFAChecker{valid: true})
	if _, err := svc.MFAEnroll(context.Background(), passPasswordStep(t, svc), "123456"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("an account with a factor could start over: err=%v", err)
	}
}

func TestLogin_ForcedEnrollmentNeedsAMailer(t *testing.T) {
	svc, mail := newEnrollmentService(t)
	mail.enrollErr = errors.New("queue full")
	if _, err := svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil); !errors.Is(err, ErrMFAEnrollmentUnavailable) {
		t.Errorf("mail refused: err=%v want ErrMFAEnrollmentUnavailable", err)
	}
	svc.mailer = nil
	if _, err := svc.Login(context.Background(), "user@example.com", "pw", "1.2.3.4", "ua", nil); !errors.Is(err, ErrMFAEnrollmentUnavailable) {
		t.Errorf("no mailer: err=%v want ErrMFAEnrollmentUnavailable", err)
	}
}

func TestHandler_MFAEnroll(t *testing.T) {
	svc, mail := newEnrollmentService(t)
	h := &Handler{authSvc: svc}
	post := func(body map[string]string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		rr := httptest.NewRecorder()
		h.MFAEnroll(rr, httptest.NewRequest(http.MethodPost, "/api/v1/auth/mfa/enroll", strings.NewReader(string(raw))))
		return rr
	}

	if rr := post(map[string]string{"mfa_token": "x"}); rr.Code != http.StatusBadRequest {
		t.Errorf("missing code: status=%d want 400", rr.Code)
	}
	if rr := post(map[string]string{"mfa_token": "unknown", "email_code": "123456"}); rr.Code != http.StatusUnauthorized {
		t.Errorf("unknown token: status=%d want 401", rr.Code)
	}
	token, code := startEnrollment(t, svc, mail)
	rr := post(map[string]string{"mfa_token": token, "email_code": code})
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"mfa_setup_secret":"secret"`) {
		t.Errorf("right code: status=%d body=%s", rr.Code, rr.Body.String())
	}
}
