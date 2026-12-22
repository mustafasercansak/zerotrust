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
)

func newRequestStore(t *testing.T) *AuthRequestStore {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { rdb.Close() })
	return NewAuthRequestStore(rdb)
}

// consentBody stores req as a pending request and returns the user's answer to it.
func consentBody(t *testing.T, h *Handler, req AuthRequest, approved bool) []byte {
	t.Helper()
	id, err := h.requests.Save(context.Background(), &req)
	if err != nil {
		t.Fatalf("save request: %v", err)
	}
	body, err := json.Marshal(ConsentRequest{RequestID: id, ClientID: req.ClientID, Scopes: req.Scopes, Approved: approved})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func (f *accessFixture) answer(t *testing.T, token string, req ConsentRequest) (int, string) {
	t.Helper()
	body, _ := json.Marshal(req)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/oauth2/consent", bytes.NewReader(body))
	r.AddCookie(&http.Cookie{Name: "access_token", Value: token})
	rr := httptest.NewRecorder()
	f.h.Consent(rr, r)
	return rr.Code, rr.Body.String()
}

// A client that asks for a new sign-in must get one: nothing in the address can
// declare an older sign-in to be the new one.
func TestAuthorize_ReauthenticationCannotBeClaimedByTheClient(t *testing.T) {
	f := newAccessFixture(t)
	old := f.sessionToken(t, time.Now().Add(-10*time.Minute))
	for _, claim := range []string{"&reauth_after=1", "&reauth=1"} {
		if loc := f.authorize(t, authorizeURL+"&prompt=login"+claim, old); loc.Path != "/auth/login" {
			t.Errorf("%s: sent to %s, want the login page", claim, loc.Path)
		}
	}

	back := f.authorize(t, authorizeURL+"&prompt=login", old).Query().Get("redirect_to")
	signedInAgain := f.sessionToken(t, time.Now())
	if loc := f.authorize(t, back+"&nonce=other", signedInAgain); loc.Path != "/auth/login" {
		t.Errorf("sign-in counted for a different request: sent to %s", loc.Path)
	}
	if loc := f.authorize(t, back, signedInAgain); loc.Path != "/oauth2/consent" {
		t.Fatalf("after the sign-in: sent to %s, want the consent page", loc.Path)
	}
	if loc := f.authorize(t, back, signedInAgain); loc.Path != "/auth/login" {
		t.Errorf("one sign-in counted twice: sent to %s", loc.Path)
	}
}

// The consent answers the request that the authorize endpoint checked. It cannot
// be made up, changed, answered by somebody else or with an older sign-in.
func TestConsent_AnswersOnlyTheCheckedRequest(t *testing.T) {
	f := newAccessFixture(t)
	clients := &openIDClientRepo{stubClientRepo{redirectURIs: []string{"http://localhost/cb"}}}
	f.svc.clientRepo, f.h.clientRepo = clients, clients
	signedIn := time.Now().Add(-time.Minute)
	token := f.sessionToken(t, signedIn)

	loc := f.authorize(t, authorizeURL+"&scope=openid&state=s1&max_age=300", token)
	id := loc.Query().Get("request_id")
	if loc.Path != "/oauth2/consent" || id == "" {
		t.Fatalf("sent to %s", loc)
	}
	good := ConsentRequest{RequestID: id, ClientID: "stub-client", Scopes: []string{"openid"}, Approved: true}

	refuse := func(name, token string, req ConsentRequest) {
		t.Helper()
		if code, body := f.answer(t, token, req); code != http.StatusBadRequest || !strings.Contains(body, "invalid_authorization_request") {
			t.Errorf("%s: status=%d body=%s", name, code, body)
		}
	}
	changed := good
	changed.RequestID = ""
	refuse("no request", token, changed)
	changed.RequestID = "made-up"
	refuse("unknown request", token, changed)
	changed = good
	changed.ClientID = "other-client"
	refuse("other client shown", token, changed)
	changed = good
	changed.Scopes = nil
	refuse("other scopes shown", token, changed)
	refuse("older sign-in", f.sessionToken(t, signedIn.Add(-time.Hour)), good)
	f.user.ID = "u2"
	refuse("other user", f.sessionToken(t, signedIn), good)
	f.user.ID = "u1"

	code, body := f.answer(t, token, good)
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, body)
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(out["redirect_url"])
	if target.Query().Get("state") != "s1" {
		t.Errorf("redirect_url=%s", target)
	}
	if _, err := f.svc.ExchangeCode(context.Background(), target.Query().Get("code"), "stub-client", "", "http://localhost/cb", pkceVerifier); err != nil {
		t.Errorf("the code does not carry the PKCE challenge of the request: %v", err)
	}
	refuse("second answer", token, good)
}

// A client without a secret proves nothing by sending one, so it needs PKCE.
func TestPublicClient_NeedsPKCE(t *testing.T) {
	f := newAccessFixture(t)
	target := strings.Split(authorizeURL, "&code_challenge=")[0] + "&state=s1"
	loc := f.authorize(t, target, f.sessionToken(t, time.Now()))
	if loc.Host != "localhost" || loc.Query().Get("error") != "invalid_request" || loc.Query().Get("state") != "s1" {
		t.Errorf("authorize without code_challenge: sent to %s", loc)
	}

	err := f.codes.Save(context.Background(), &AuthCodeSession{
		Code: "no-pkce", UserID: f.user.ID, ClientID: "client", RedirectURI: "http://localhost/cb", AuthTime: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ExchangeCode(context.Background(), "no-pkce", "client", "made-up-secret", "http://localhost/cb", ""); err != ErrInvalidGrant {
		t.Errorf("err=%v want ErrInvalidGrant", err)
	}
}

// Addresses stored before the redirect rule existed must not receive codes.
func TestAuthorize_RefusesAStoredUnsafeRedirectURI(t *testing.T) {
	f := newAccessFixture(t)
	f.h.clientRepo = &stubClientRepo{redirectURIs: []string{"http://app.example.com/cb"}}
	target := strings.Replace(authorizeURL, url.QueryEscape("http://localhost/cb"), url.QueryEscape("http://app.example.com/cb"), 1)
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.AddCookie(&http.Cookie{Name: "access_token", Value: f.sessionToken(t, time.Now())})
	rr := httptest.NewRecorder()
	f.h.Authorize(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_redirect_uri") {
		t.Errorf("status=%d body=%s location=%s", rr.Code, rr.Body.String(), rr.Header().Get("Location"))
	}
}

// Whole seconds are not enough to tell two sign-ins apart: the one the user was
// sent away with, one from another browser just before, and the new one.
func TestAuthorize_ReauthenticationWithinOneSecond(t *testing.T) {
	f := newAccessFixture(t)
	// Stay within one second, where whole seconds cannot tell the times apart.
	for ns := time.Now().Nanosecond(); ns < 100e6 || ns > 700e6; ns = time.Now().Nanosecond() {
		time.Sleep(10 * time.Millisecond)
	}
	now := time.Now()
	current := f.tokenOfLogin(t, "current", now)
	other := f.tokenOfLogin(t, "other-browser", now.Add(-20*time.Millisecond))
	back := f.authorize(t, authorizeURL+"&prompt=login", current).Query().Get("redirect_to")
	for name, token := range map[string]string{
		"the same sign-in":              current,
		"the same sign-in, later clock": f.tokenOfLogin(t, "current", now.Add(time.Minute)),
		"a sign-in from before":         other,
		"a token without a login ID":    f.tokenOfLogin(t, "", now.Add(time.Minute)),
	} {
		if loc := f.authorize(t, back, token); loc.Path != "/auth/login" {
			t.Errorf("%s was accepted: sent to %s", name, loc.Path)
		}
	}
	if loc := f.authorize(t, back, f.tokenOfLogin(t, "new", time.Now())); loc.Path != "/oauth2/consent" {
		t.Errorf("the new sign-in: sent to %s, want the consent page", loc.Path)
	}
}

// One consent gives one code, and a consent is only used up together with it.
func TestSaveAnswer_UsesTheRequestUpWithTheCode(t *testing.T) {
	ctx := context.Background()
	requests := newRequestStore(t)
	codes := NewAuthCodeStore(requests.rdb)
	id, err := requests.Save(ctx, &AuthRequest{UserID: "u1", ClientID: "c1"})
	if err != nil {
		t.Fatal(err)
	}
	first := &AuthCodeSession{Code: "first", UserID: "u1", ClientID: "c1"}
	if err := codes.SaveAnswer(ctx, id, first); err != nil {
		t.Fatalf("first answer: %v", err)
	}
	if _, err := requests.Peek(ctx, id); err != ErrAuthRequestInvalid {
		t.Errorf("the request is still open: err=%v", err)
	}
	// The Redis client repeats a command when it lost the reply.
	if err := codes.SaveAnswer(ctx, id, first); err != nil {
		t.Errorf("repeated command: %v", err)
	}
	if err := codes.SaveAnswer(ctx, id, &AuthCodeSession{Code: "second", UserID: "u1", ClientID: "c1"}); err != ErrAuthRequestInvalid {
		t.Errorf("second answer: err=%v want ErrAuthRequestInvalid", err)
	}
	if _, err := codes.GetAndConsume(ctx, "second"); err != ErrAuthCodeNotFound {
		t.Errorf("the second answer got a code: err=%v", err)
	}
	if got, err := codes.GetAndConsume(ctx, "first"); err != nil || got.UserID != "u1" {
		t.Errorf("first code: %+v err=%v", got, err)
	}
}

// A consent whose code could not be stored must stay answerable. Redis does not
// undo the part of a script that ran before the error.
func TestSaveAnswer_KeepsTheRequestWhenTheCodeCannotBeStored(t *testing.T) {
	ctx := context.Background()
	requests := newRequestStore(t)
	id, err := requests.Save(ctx, &AuthRequest{UserID: "u1", ClientID: "c1"})
	if err != nil {
		t.Fatal(err)
	}
	broken := &AuthCodeStore{rdb: requests.rdb, ttl: -time.Second} // refused by SET
	answer := &AuthCodeSession{Code: "code", UserID: "u1", ClientID: "c1"}
	if err := broken.SaveAnswer(ctx, id, answer); err == nil || err == ErrAuthRequestInvalid {
		t.Fatalf("err=%v want the error of Redis", err)
	}
	if err := NewAuthCodeStore(requests.rdb).SaveAnswer(ctx, id, answer); err != nil {
		t.Errorf("second try: %v", err)
	}
}

// A code issued for an address that the redirect rule refuses today is worthless.
func TestExchangeCode_RefusesAnUnsafeRedirectURI(t *testing.T) {
	f := newAccessFixture(t)
	const unsafe = "http://app.example.com/cb"
	if err := f.codes.Save(context.Background(), &AuthCodeSession{
		Code: "unsafe", UserID: f.user.ID, ClientID: "client", RedirectURI: unsafe,
		CodeChallenge: pkceChallenge, CodeChallengeMethod: "S256", AuthTime: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.ExchangeCode(context.Background(), "unsafe", "client", "", unsafe, pkceVerifier); err != ErrInvalidRedirectURI {
		t.Errorf("err=%v want ErrInvalidRedirectURI", err)
	}
}
