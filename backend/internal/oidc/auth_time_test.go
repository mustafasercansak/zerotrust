package oidc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/zerotrust/backend/internal/auth"
)

// sessionToken signs a session token that was just refreshed but belongs to a
// sign-in at the given time.
func (f *accessFixture) sessionToken(t *testing.T, signedIn time.Time) string {
	t.Helper()
	return f.tokenOfLogin(t, uuid.NewString(), signedIn)
}

func (f *accessFixture) tokenOfLogin(t *testing.T, loginID string, signedIn time.Time) string {
	t.Helper()
	token, err := f.ks.Sign(auth.Claims{
		UserID: f.user.ID, SubType: auth.SubTypeUser, TokenUse: auth.TokenUseSession,
		LoginID: loginID, SignedInAt: signedIn.UnixMilli(), Generation: f.user.AuthGeneration,
		RegisteredClaims: jwt.RegisteredClaims{
			ID: "jti", IssuedAt: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Minute)),
		},
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return token
}

func (f *accessFixture) authorize(t *testing.T, target, token string) *url.URL {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: "access_token", Value: token})
	rr := httptest.NewRecorder()
	f.h.Authorize(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("status=%d: %s", rr.Code, rr.Body.String())
	}
	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

const authorizeURL = "/oauth2/authorize?client_id=stub-client&redirect_uri=http%3A%2F%2Flocalhost%2Fcb&response_type=code&code_challenge=" + pkceChallenge + "&code_challenge_method=S256"

// The access token is renewed every minute, so its issue time says nothing about
// when the user signed in.
func TestAuthorize_MaxAgeCountsFromTheSignIn(t *testing.T) {
	f := newAccessFixture(t)
	old := f.sessionToken(t, time.Now().Add(-10*time.Minute))
	if loc := f.authorize(t, authorizeURL+"&max_age=300", old); loc.Path != "/auth/login" {
		t.Errorf("signed in 10 minutes ago, max_age 5 minutes: sent to %s, want the login page", loc.Path)
	}
	if loc := f.authorize(t, authorizeURL+"&max_age=3600", old); loc.Path != "/oauth2/consent" {
		t.Errorf("signed in 10 minutes ago, max_age 1 hour: sent to %s, want the consent page", loc.Path)
	}
}

// After the sign-in the login page returns to the same address; that request must
// go on to the consent page instead of asking again for ever.
func TestAuthorize_ReauthenticationAsksOnce(t *testing.T) {
	for _, param := range []string{"&prompt=login", "&max_age=0"} {
		t.Run(param, func(t *testing.T) {
			f := newAccessFixture(t)
			old := f.sessionToken(t, time.Now().Add(-10*time.Minute))
			loc := f.authorize(t, authorizeURL+param, old)
			if loc.Path != "/auth/login" {
				t.Fatalf("sent to %s, want the login page", loc.Path)
			}
			back := loc.Query().Get("redirect_to")
			if !strings.HasPrefix(back, "/oauth2/authorize?") {
				t.Fatalf("redirect_to=%q", back)
			}
			// Coming back without having signed in again changes nothing.
			if loc := f.authorize(t, back, old); loc.Path != "/auth/login" {
				t.Errorf("old sign-in accepted: sent to %s", loc.Path)
			}
			if loc := f.authorize(t, back, f.sessionToken(t, time.Now())); loc.Path != "/oauth2/consent" {
				t.Errorf("after the sign-in: sent to %s, want the consent page", loc.Path)
			}
		})
	}
}

type openIDClientRepo struct{ stubClientRepo }

func (r *openIDClientRepo) FindByClientID(_ context.Context, clientID string) (*Client, error) {
	return &Client{ClientID: clientID, RedirectURIs: r.redirectURIs, AllowedScopes: []string{"openid"}}, nil
}

func TestIDToken_AuthTimeIsTheSignIn(t *testing.T) {
	f := newAccessFixture(t)
	f.svc.clientRepo = &openIDClientRepo{stubClientRepo{redirectURIs: []string{"http://localhost/cb"}}}
	signedIn := time.Now().Add(-25 * time.Minute)
	req := &AuthRequest{
		UserID: f.user.ID, ClientID: "stub-client", RedirectURI: "http://localhost/cb",
		Scopes: []string{"openid"}, CodeChallenge: pkceChallenge, CodeChallengeMethod: "S256",
	}
	id, err := f.h.requests.Save(context.Background(), req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	code, err := f.svc.CreateAuthCode(context.Background(), id, req, &auth.Claims{UserID: f.user.ID, SignedInAt: signedIn.UnixMilli()})
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	resp, err := f.svc.ExchangeCode(context.Background(), code, "stub-client", "", "http://localhost/cb", pkceVerifier)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(resp.IDToken, claims); err != nil {
		t.Fatalf("id token: %v", err)
	}
	if got, _ := claims["auth_time"].(float64); int64(got) != signedIn.Unix() {
		t.Errorf("auth_time=%v, want %d", claims["auth_time"], signedIn.Unix())
	}
}
