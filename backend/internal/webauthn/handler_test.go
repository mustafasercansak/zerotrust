package webauthn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/internal/user"
	authmw "github.com/zerotrust/backend/pkg/middleware"
)

type fakeService struct {
	beginOpts  json.RawMessage
	beginErr   error
	finishErr  error
	finishName string
	finishBody []byte
	listMeta   []CredentialMeta
	listErr    error
	deleteErr   error
	deletedID   string
	renameErr   error
	renamedID   string
	renamedName string
	loginBody   []byte
	ceremony    string
}

func (f *fakeService) BeginRegistration(_ context.Context, _, _, _ string) (json.RawMessage, error) {
	return f.beginOpts, f.beginErr
}
func (f *fakeService) FinishRegistration(_ context.Context, _ string, _ int64, _, _, credName string, body []byte) error {
	f.finishName = credName
	f.finishBody = body
	return f.finishErr
}
func (f *fakeService) ListCredentials(_ context.Context, _ string) ([]CredentialMeta, error) {
	return f.listMeta, f.listErr
}
func (f *fakeService) DeleteCredential(_ context.Context, id, _ string) error {
	f.deletedID = id
	return f.deleteErr
}
func (f *fakeService) RenameCredential(_ context.Context, id, _, name string) error {
	f.renamedID = id
	f.renamedName = name
	return f.renameErr
}

func (f *fakeService) BeginLogin(_ context.Context, _, _, _, ceremony string) (json.RawMessage, error) {
	f.ceremony = ceremony
	return f.beginOpts, f.beginErr
}
func (f *fakeService) FinishLogin(_ context.Context, _, _, _, ceremony string, body []byte) error {
	f.ceremony = ceremony
	f.loginBody = body
	return f.finishErr
}

func authedReq(method, body string) *http.Request {
	r := httptest.NewRequest(method, "/", bytes.NewBufferString(body))
	ctx := context.WithValue(r.Context(), authmw.ClaimsKey, &auth.Claims{UserID: "u1", LoginID: "login1", Email: "u@example.com"})
	return r.WithContext(ctx)
}

func TestRegisterBegin_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	// No claims in context.
	h.RegisterBegin(w, httptest.NewRequest(http.MethodPost, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestRegisterBegin_ReturnsOptions(t *testing.T) {
	h := NewHandler(&fakeService{beginOpts: json.RawMessage(`{"publicKey":{"x":1}}`)})
	w := httptest.NewRecorder()
	h.RegisterBegin(w, authedReq(http.MethodPost, ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("publicKey")) {
		t.Fatalf("expected options body, got %s", w.Body.String())
	}
}

func TestRegisterFinish_DefaultsNameAndPassesCredential(t *testing.T) {
	f := &fakeService{}
	h := NewHandler(f)
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, `{"credential":{"id":"abc"}}`))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if f.finishName != "Passkey" {
		t.Fatalf("expected default name 'Passkey', got %q", f.finishName)
	}
	if !bytes.Contains(f.finishBody, []byte(`"id":"abc"`)) {
		t.Fatalf("credential not forwarded: %s", f.finishBody)
	}
}

func TestRegisterFinish_MissingCredential(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, `{"name":"x"}`))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestRegisterFinish_DuplicateCredential(t *testing.T) {
	h := NewHandler(&fakeService{finishErr: ErrCredentialInUse})
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, `{"name":"x","credential":{"id":"abc"}}`))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d", w.Code)
	}
}

func TestRegisterBegin_ServiceError(t *testing.T) {
	h := NewHandler(&fakeService{beginErr: errors.New("boom")})
	w := httptest.NewRecorder()
	h.RegisterBegin(w, authedReq(http.MethodPost, ""))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}
}

func TestRegisterFinish_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.RegisterFinish(w, httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"credential":{"id":"a"}}`)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestRegisterFinish_CeremonyExpired(t *testing.T) {
	h := NewHandler(&fakeService{finishErr: ErrSessionNotFound})
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, `{"credential":{"id":"abc"}}`))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("ceremony_expired")) {
		t.Fatalf("expected ceremony_expired, got %s", w.Body.String())
	}
}

func TestRegisterFinish_InvalidCredential(t *testing.T) {
	h := NewHandler(&fakeService{finishErr: errors.New("bad attestation")})
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, `{"credential":{"id":"abc"}}`))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("invalid_credential")) {
		t.Fatalf("expected invalid_credential, got %s", w.Body.String())
	}
}

func TestRegisterFinish_LongNameTruncated(t *testing.T) {
	f := &fakeService{}
	h := NewHandler(f)
	longName := strings.Repeat("é", 150) // 150 runes
	body := `{"name":"` + longName + `","credential":{"id":"abc"}}`
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, body))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if n := len([]rune(f.finishName)); n != 100 {
		t.Fatalf("expected name truncated to 100 runes, got %d", n)
	}
}

func TestList_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.List(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestList_ServiceError(t *testing.T) {
	h := NewHandler(&fakeService{listErr: errors.New("db down")})
	w := httptest.NewRecorder()
	h.List(w, authedReq(http.MethodGet, ""))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}
}

func TestDelete_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.Delete(w, httptest.NewRequest(http.MethodDelete, "/", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestDelete_InternalError(t *testing.T) {
	h := NewHandler(&fakeService{deleteErr: errors.New("db down")})
	r := authedReq(http.MethodDelete, "")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "c1")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	h.Delete(w, r)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", w.Code)
	}
}

func TestList_ReturnsCredentials(t *testing.T) {
	h := NewHandler(&fakeService{listMeta: []CredentialMeta{{ID: "c1", Name: "YubiKey"}}})
	w := httptest.NewRecorder()
	h.List(w, authedReq(http.MethodGet, ""))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("YubiKey")) {
		t.Fatalf("expected credential in body, got %s", w.Body.String())
	}
}

func TestDelete_NotFound(t *testing.T) {
	h := NewHandler(&fakeService{deleteErr: ErrNotFound})
	r := authedReq(http.MethodDelete, "")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "missing")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	h.Delete(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestDelete_Success(t *testing.T) {
	f := &fakeService{}
	h := NewHandler(f)
	r := authedReq(http.MethodDelete, "")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "c1")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	h.Delete(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", w.Code)
	}
	if f.deletedID != "c1" {
		t.Fatalf("expected delete of c1, got %q", f.deletedID)
	}
}

type mockNotif struct {
	calls []struct{ alertType, to string }
}

func (m *mockNotif) SendSecurityAlert(_ context.Context, to, alertType, _, _, _ string) error {
	m.calls = append(m.calls, struct{ alertType, to string }{alertType, to})
	return nil
}

func TestRegisterFinish_SendsPasskeyRegisteredAlert(t *testing.T) {
	n := &mockNotif{}
	h := NewHandler(&fakeService{})
	h.ConfigureNotifier(n)
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, `{"name":"YubiKey","credential":{"id":"abc"}}`))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	if len(n.calls) != 1 || n.calls[0].alertType != "passkey_registered" {
		t.Fatalf("expected passkey_registered alert, got %+v", n.calls)
	}
	if n.calls[0].to != "u@example.com" {
		t.Fatalf("expected alert to u@example.com, got %s", n.calls[0].to)
	}
}

func TestDelete_SendsPasskeyRemovedAlert(t *testing.T) {
	n := &mockNotif{}
	h := NewHandler(&fakeService{})
	h.ConfigureNotifier(n)
	r := authedReq(http.MethodDelete, "")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "c1")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	h.Delete(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", w.Code)
	}
	if len(n.calls) != 1 || n.calls[0].alertType != "passkey_removed" {
		t.Fatalf("expected passkey_removed alert, got %+v", n.calls)
	}
}

func TestRegisterFinish_NoAlertWithoutNotifier(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.RegisterFinish(w, authedReq(http.MethodPost, `{"credential":{"id":"abc"}}`))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestRename_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.Rename(w, httptest.NewRequest(http.MethodPatch, "/", bytes.NewBufferString(`{"name":"New"}`)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
}

func TestRename_InvalidRequest(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.Rename(w, authedReq(http.MethodPatch, `bad`))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestRename_NameCannotBeEmpty(t *testing.T) {
	h := NewHandler(&fakeService{})
	w := httptest.NewRecorder()
	h.Rename(w, authedReq(http.MethodPatch, `{"name":"  "}`))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
}

func TestRename_NotFound(t *testing.T) {
	h := NewHandler(&fakeService{renameErr: ErrNotFound})
	r := authedReq(http.MethodPatch, `{"name":"New Key"}`)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "missing")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	h.Rename(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", w.Code)
	}
}

func TestRename_Success(t *testing.T) {
	f := &fakeService{}
	h := NewHandler(f)
	r := authedReq(http.MethodPatch, `{"name":"New Key"}`)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", "c1")
	r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()
	h.Rename(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", w.Code, w.Body.String())
	}
	if f.renamedID != "c1" || f.renamedName != "New Key" {
		t.Fatalf("expected rename of c1 to 'New Key', got id=%q, name=%q", f.renamedID, f.renamedName)
	}
}

func TestStepUp_ConfirmsTheSessionWithAPasskey(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	finish := func(svc *fakeService, body string) (int, string) {
		h := NewHandler(svc)
		h.ConfigureStepUp(rdb, time.Minute)
		req := authedReq(http.MethodPost, body)
		rr := httptest.NewRecorder()
		h.StepUpFinish(rr, req)
		return rr.Code, rr.Body.String()
	}
	confirmed := func() bool {
		return authmw.HasRecentMFA(context.Background(), rdb, authmw.ClaimsFrom(authedReq(http.MethodPost, "").Context()))
	}
	const body = `{"credential":{"id":"abc"},"reason":"user.update"}`

	for name, tc := range map[string]struct {
		err  error
		body string
		want string
	}{
		"rejected assertion": {errors.New("bad signature"), body, "invalid_credential"},
		"expired ceremony":   {ErrSessionNotFound, body, "ceremony_expired"},
		"no credential":      {nil, `{}`, "invalid_request"},
	} {
		if code, got := finish(&fakeService{finishErr: tc.err}, tc.body); code != http.StatusBadRequest || !strings.Contains(got, tc.want) {
			t.Errorf("%s: status=%d body=%s want 400 %s", name, code, got, tc.want)
		}
		if confirmed() {
			t.Fatalf("%s: the session was marked as confirmed", name)
		}
	}

	svc := &fakeService{}
	if code, got := finish(svc, body); code != http.StatusOK {
		t.Fatalf("valid assertion: status=%d body=%s", code, got)
	}
	if string(svc.loginBody) != `{"id":"abc"}` {
		t.Errorf("assertion passed on as %s", svc.loginBody)
	}
	if !confirmed() {
		t.Error("the session was not marked as confirmed")
	}
}

func TestStepUpBegin(t *testing.T) {
	for name, tc := range map[string]struct {
		svc  *fakeService
		code int
		want string
	}{
		"options":     {&fakeService{beginOpts: json.RawMessage(`{"publicKey":{}}`)}, http.StatusOK, "publicKey"},
		"no passkey":  {&fakeService{beginErr: ErrNoCredentials}, http.StatusBadRequest, "no_passkey"},
		"store error": {&fakeService{beginErr: errors.New("down")}, http.StatusInternalServerError, "internal_error"},
	} {
		rr := httptest.NewRecorder()
		NewHandler(tc.svc).StepUpBegin(rr, authedReq(http.MethodPost, ""))
		if rr.Code != tc.code || !strings.Contains(rr.Body.String(), tc.want) {
			t.Errorf("%s: status=%d body=%s", name, rr.Code, rr.Body.String())
		}
	}
}

func TestStepUp_RequiresAuthAndStore(t *testing.T) {
	h := NewHandler(&fakeService{})
	for name, handler := range map[string]http.HandlerFunc{"begin": h.StepUpBegin, "finish": h.StepUpFinish} {
		rr := httptest.NewRecorder()
		handler(rr, httptest.NewRequest(http.MethodPost, "/", nil))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s without a session: status=%d want 401", name, rr.Code)
		}
	}
	rr := httptest.NewRecorder()
	h.StepUpFinish(rr, authedReq(http.MethodPost, "{}"))
	if rr.Code != http.StatusServiceUnavailable {
		t.Errorf("finish without a store: status=%d want 503", rr.Code)
	}
}

// The tokens may be renewed between the two calls; another sign-in of the same
// user is another ceremony, even in the same second.
func TestStepUpCeremony_BelongsToTheSession(t *testing.T) {
	ceremony := func(login, jti string) string {
		svc := &fakeService{}
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		claims := &auth.Claims{UserID: "u1", LoginID: login, SignedInAt: 1000, RegisteredClaims: jwt.RegisteredClaims{ID: jti}}
		NewHandler(svc).StepUpBegin(httptest.NewRecorder(), req.WithContext(context.WithValue(req.Context(), authmw.ClaimsKey, claims)))
		return svc.ceremony
	}
	if a, b := ceremony("one", "a"), ceremony("one", "b"); a != b || !strings.HasPrefix(a, "step-up:") {
		t.Errorf("same session: %q and %q", a, b)
	}
	if a, b := ceremony("one", "a"), ceremony("two", "a"); a == b {
		t.Errorf("two sessions share the ceremony %q", a)
	}
}

// The session was signed out everywhere while the passkey was being created.
func TestRegisterFinish_SignedOutMeanwhile(t *testing.T) {
	rr := httptest.NewRecorder()
	NewHandler(&fakeService{finishErr: user.ErrSignedOut}).RegisterFinish(rr, authedReq(http.MethodPost, `{"name":"k","credential":{"id":"abc"}}`))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("status=%d want 401: %s", rr.Code, rr.Body.String())
	}
}
