package oidc

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/internal/user"
)

const (
	pkceChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	pkceVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

// staticSettings answers setting reads from a map.
type staticSettings map[string]string

func (s staticSettings) GetInt(_ context.Context, _ string, def int) int { return def }
func (s staticSettings) GetString(_ context.Context, key, def string) string {
	if v, ok := s[key]; ok {
		return v
	}
	return def
}
func (s staticSettings) GetBool(_ context.Context, key string, def bool) bool {
	if v, ok := s[key]; ok {
		return v == "true"
	}
	return def
}

type accessFixture struct {
	h        *Handler
	svc      *Service
	codes    *AuthCodeStore
	refresh  *RefreshTokenStore
	user     *user.User
	settings staticSettings
	ks       *auth.KeyStore
}

func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { rdb.Close() })
	ks, err := auth.LoadOrGenerateKeyStore("", "", auth.AlgEdDSA)
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}

	f := &accessFixture{
		codes:    NewAuthCodeStore(rdb),
		refresh:  NewRefreshTokenStore(rdb),
		user:     &user.User{ID: "u1", Email: "u1@example.com", Locale: "en", IsActive: true},
		settings: staticSettings{},
		ks:       ks,
	}
	clients := &stubClientRepo{redirectURIs: []string{"http://localhost/cb"}}
	userSvc := user.NewService(&mockUserReader{user: f.user})
	f.svc = NewService(clients, f.codes, userSvc, ks, "https://issuer.example.com", f.refresh)
	f.h = &Handler{
		svc: f.svc, clientRepo: clients, userSvc: userSvc, ks: ks,
		authSvc:      auth.NewService(userSvc, &mockSessionRepo{}, &testServiceAccountStore{}, rdb, ks, nil, f.settings),
		issuer:       "https://issuer.example.com",
		publicAppURL: "http://localhost:3000",
		requests:     NewAuthRequestStore(rdb),
	}
	return f
}

func (f *accessFixture) saveCode(t *testing.T, code string) {
	t.Helper()
	err := f.codes.Save(context.Background(), &AuthCodeSession{
		Code: code, UserID: f.user.ID, ClientID: "client", RedirectURI: "http://localhost/cb",
		Scopes: []string{"openid", "email"}, CodeChallenge: pkceChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now(),
	})
	if err != nil {
		t.Fatalf("save code: %v", err)
	}
}

func (f *accessFixture) accessToken(t *testing.T) string {
	t.Helper()
	f.saveCode(t, "code-access")
	resp, err := f.svc.ExchangeCode(context.Background(), "code-access", "client", "", "http://localhost/cb", pkceVerifier)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	return resp.AccessToken
}

func (f *accessFixture) userInfoStatus(token string) int {
	req := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	f.h.UserInfo(rr, req)
	return rr.Code
}

func (f *accessFixture) introspectActive(t *testing.T, token string) bool {
	t.Helper()
	form := url.Values{"client_id": {"client"}, "client_secret": {"s"}, "token": {token}}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	f.h.Introspect(rr, req)
	var out struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatalf("introspect response: %v", err)
	}
	return out.Active
}

// A deactivated account must lose its OIDC access tokens at once, not when they
// expire an hour later.
func TestAccessToken_DeactivatedUserIsRejected(t *testing.T) {
	f := newAccessFixture(t)
	token := f.accessToken(t)
	if code := f.userInfoStatus(token); code != http.StatusOK {
		t.Fatalf("active user: userinfo status=%d want 200", code)
	}
	if !f.introspectActive(t, token) {
		t.Fatal("active user: introspect says inactive")
	}

	f.user.IsActive = false
	if code := f.userInfoStatus(token); code != http.StatusUnauthorized {
		t.Errorf("deactivated user: userinfo status=%d want 401", code)
	}
	if f.introspectActive(t, token) {
		t.Error("deactivated user: introspect says active")
	}
}

// Signing a user out everywhere covers the access tokens and authorization
// codes that external clients already hold.
func TestAccessToken_SignOutEverywhereInvalidatesIssuedTokens(t *testing.T) {
	f := newAccessFixture(t)
	token := f.accessToken(t)
	f.saveCode(t, "code-pending")

	f.signOutEverywhere()
	if code := f.userInfoStatus(token); code != http.StatusUnauthorized {
		t.Errorf("userinfo status=%d want 401", code)
	}
	if f.introspectActive(t, token) {
		t.Error("introspect says active")
	}
	if _, err := f.svc.ExchangeCode(context.Background(), "code-pending", "client", "", "http://localhost/cb", pkceVerifier); err != ErrInvalidGrant {
		t.Errorf("code issued before the revocation: err=%v want ErrInvalidGrant", err)
	}
	// The same second, but the next generation.
	if err := f.codes.Save(context.Background(), &AuthCodeSession{
		Code: "code-after", UserID: f.user.ID, ClientID: "client", RedirectURI: "http://localhost/cb",
		CodeChallenge: pkceChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now(), Generation: f.user.AuthGeneration,
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := f.svc.ExchangeCode(context.Background(), "code-after", "client", "", "http://localhost/cb", pkceVerifier)
	if err != nil {
		t.Fatalf("code issued after the revocation: %v", err)
	}
	if code := f.userInfoStatus(resp.AccessToken); code != http.StatusOK {
		t.Errorf("token issued after the revocation: userinfo status=%d want 200", code)
	}
}

// signOutEverywhere does what the database part of a password reset does. Redis
// is left alone, as if its cleanup had failed.
func (f *accessFixture) signOutEverywhere() {
	f.user.AuthGeneration++
}

// A refresh token must die with the password even when Redis could not be
// cleaned up, and so must one that was being rotated at that moment: it is saved
// after the cleanup but belongs to the old grant.
func TestRefreshToken_OldGrantsDoNotSurviveASignOut(t *testing.T) {
	ctx := context.Background()
	f := newAccessFixture(t)
	refresh := func(token string) (*TokenResponse, error) {
		return f.svc.ExchangeRefreshToken(ctx, token, "client", "", nil)
	}
	save := func() string {
		token, err := f.refresh.Save(ctx, &OIDCRefreshSession{
			UserID: f.user.ID, ClientID: "client", Scopes: []string{"offline_access"}, AuthTime: time.Now(), Generation: f.user.AuthGeneration,
		})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	missed := save()
	rotated, err := refresh(save())
	if err != nil {
		t.Fatalf("refresh before the sign-out: %v", err)
	}
	f.signOutEverywhere()

	if _, err := refresh(missed); err != ErrInvalidGrant {
		t.Errorf("token missed by the cleanup: err=%v want ErrInvalidGrant", err)
	}
	if _, err := refresh(rotated.RefreshToken); err != ErrInvalidGrant {
		t.Errorf("token rotated just before the sign-out: err=%v want ErrInvalidGrant", err)
	}
	if _, err := refresh(save()); err != nil {
		t.Errorf("grant given after the sign-out: %v", err)
	}
}

// The whole chain keeps the generation of the grant.
func TestExchangeCode_RefreshTokenKeepsTheGeneration(t *testing.T) {
	ctx := context.Background()
	f := newAccessFixture(t)
	f.user.AuthGeneration = 7
	if err := f.codes.Save(ctx, &AuthCodeSession{
		Code: "code-offline", UserID: f.user.ID, ClientID: "client", RedirectURI: "http://localhost/cb",
		Scopes: []string{"offline_access"}, CodeChallenge: pkceChallenge, CodeChallengeMethod: "S256",
		AuthTime: time.Now(), Generation: 7,
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := f.svc.ExchangeCode(ctx, "code-offline", "client", "", "http://localhost/cb", pkceVerifier)
	if err != nil {
		t.Fatal(err)
	}
	next, err := f.svc.ExchangeRefreshToken(ctx, resp.RefreshToken, "client", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := f.refresh.Peek(ctx, next.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Generation != 7 {
		t.Errorf("generation=%d want 7", sess.Generation)
	}
}

// PKCE does not replace the secret of a client that has one, and a failed
// attempt must not burn the code of the real client.
func TestExchangeCode_ConfidentialClientNeedsSecretDespitePKCE(t *testing.T) {
	f := newAccessFixture(t)
	f.svc.clientRepo = &stubSecretClientRepo{}
	f.saveCode(t, "code-secret")

	exchange := func(secret string) error {
		_, err := f.svc.ExchangeCode(context.Background(), "code-secret", "client", secret, "http://localhost/cb", pkceVerifier)
		return err
	}
	if err := exchange(""); err != ErrInvalidGrant {
		t.Fatalf("no secret: err=%v want ErrInvalidGrant", err)
	}
	if err := exchange("wrong"); err != ErrInvalidGrant {
		t.Fatalf("wrong secret: err=%v want ErrInvalidGrant", err)
	}
	if err := exchange(stubSecretClientSecret); err != nil {
		t.Fatalf("right secret: %v", err)
	}
}

func (f *accessFixture) sessionCookie(t *testing.T) *http.Cookie {
	t.Helper()
	pair, err := auth.GenerateTokenPair(f.ks, f.user.ID, f.user.Email, "en", nil, nil, time.Minute)
	if err != nil {
		t.Fatalf("token pair: %v", err)
	}
	return &http.Cookie{Name: "access_token", Value: pair.AccessToken}
}

func (f *accessFixture) consent(t *testing.T, clientInfo string) (int, string) {
	t.Helper()
	body := consentBody(t, f.h, AuthRequest{
		UserID: f.user.ID, ClientID: "client", RedirectURI: "http://localhost/cb",
		CodeChallenge: pkceChallenge, CodeChallengeMethod: "S256",
	}, true)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/oauth2/consent", bytes.NewReader(body))
	req.RemoteAddr = "10.0.0.5:1234"
	if clientInfo != "" {
		req.Header.Set("X-Client-Info", clientInfo)
	}
	req.AddCookie(f.sessionCookie(t))
	rr := httptest.NewRecorder()
	f.h.Consent(rr, req)
	return rr.Code, rr.Body.String()
}

func (f *accessFixture) authorizeLocation(t *testing.T) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?client_id=client&response_type=code&state=s1&redirect_uri=http://localhost/cb&code_challenge="+pkceChallenge, nil)
	req.RemoteAddr = "10.0.0.5:1234"
	req.AddCookie(f.sessionCookie(t))
	rr := httptest.NewRecorder()
	f.h.Authorize(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("authorize status=%d want 302", rr.Code)
	}
	return rr.Header().Get("Location")
}

// The browser-facing OIDC steps follow the same access rules as every other
// endpoint that accepts the session cookie.
func TestAuthorizeAndConsent_ApplyAccessPolicy(t *testing.T) {
	t.Run("allowed", func(t *testing.T) {
		f := newAccessFixture(t)
		f.settings["ip_allowlist"] = "10.0.0.0/8"
		if loc := f.authorizeLocation(t); !strings.HasPrefix(loc, "http://localhost:3000/oauth2/consent?") {
			t.Errorf("authorize goes to %q", loc)
		}
		if code, body := f.consent(t, ""); code != http.StatusOK {
			t.Errorf("consent status=%d body=%s", code, body)
		}
	})

	t.Run("address outside the allowlist", func(t *testing.T) {
		f := newAccessFixture(t)
		f.settings["ip_allowlist"] = "203.0.113.0/24"
		if loc := f.authorizeLocation(t); loc != "http://localhost/cb?error=access_denied&state=s1" {
			t.Errorf("authorize goes to %q", loc)
		}
		if code, body := f.consent(t, ""); code != http.StatusForbidden || !strings.Contains(body, "ip_not_allowed") {
			t.Errorf("consent status=%d body=%s want 403 ip_not_allowed", code, body)
		}
	})

	t.Run("deactivated account", func(t *testing.T) {
		f := newAccessFixture(t)
		f.user.IsActive = false
		if loc := f.authorizeLocation(t); !strings.HasPrefix(loc, "http://localhost:3000/auth/login?") {
			t.Errorf("authorize goes to %q", loc)
		}
		if code, body := f.consent(t, ""); code != http.StatusUnauthorized {
			t.Errorf("consent status=%d body=%s want 401", code, body)
		}
	})

	// A page navigation carries no X-Client-Info, so the device rule can only be
	// applied to the consent call, which is the one that grants access.
	t.Run("device rule", func(t *testing.T) {
		f := newAccessFixture(t)
		f.settings["device_trust_enabled"] = "true"
		f.settings["device_trust_allowed_os"] = "windows"
		if loc := f.authorizeLocation(t); !strings.HasPrefix(loc, "http://localhost:3000/oauth2/consent?") {
			t.Errorf("authorize goes to %q", loc)
		}
		if code, body := f.consent(t, `{"os":"linux"}`); code != http.StatusForbidden || !strings.Contains(body, "device_not_allowed") {
			t.Errorf("linux consent status=%d body=%s want 403 device_not_allowed", code, body)
		}
		if code, body := f.consent(t, `{"os":"windows"}`); code != http.StatusOK {
			t.Errorf("windows consent status=%d body=%s want 200", code, body)
		}
	})
}
