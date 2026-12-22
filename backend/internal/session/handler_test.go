package session

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"
	"github.com/zerotrust/backend/internal/auth"
	authmw "github.com/zerotrust/backend/pkg/middleware"
)

type fakeStore struct {
	listForUserResp    []SessionInfo
	listForUserErr     error
	listForUserCalled  bool
	listForUserUserID  string
	listForUserLogin   string
	revokeByIDErr      error
	revokeOthersErr    error
	revokeByIDCalled   bool
	revokeOthersCalled bool
	revokeByIDID       string
	revokeByIDUserID   string
	revokeOthersUserID string
	revokeOthersLogin  string
}

func (s *fakeStore) ListForUser(ctx context.Context, userID, currentLoginID string) ([]SessionInfo, error) {
	s.listForUserCalled = true
	s.listForUserUserID = userID
	s.listForUserLogin = currentLoginID
	if s.listForUserErr != nil {
		return nil, s.listForUserErr
	}
	return s.listForUserResp, nil
}

func (s *fakeStore) RevokeByID(ctx context.Context, id, userID string) error {
	s.revokeByIDCalled = true
	s.revokeByIDID = id
	s.revokeByIDUserID = userID
	return s.revokeByIDErr
}

func (s *fakeStore) RevokeOtherSessions(ctx context.Context, userID, currentLoginID string) error {
	s.revokeOthersCalled = true
	s.revokeOthersUserID = userID
	s.revokeOthersLogin = currentLoginID
	return s.revokeOthersErr
}

func withClaims(r *http.Request, userID string) *http.Request {
	claims := &auth.Claims{UserID: userID, LoginID: "login1"}
	ctx := context.WithValue(r.Context(), authmw.ClaimsKey, claims)
	return r.WithContext(ctx)
}

func withClaimsExpiryAndJTI(r *http.Request, userID, jti string, expiresAt time.Time) *http.Request {
	claims := &auth.Claims{
		UserID: userID,
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
	ctx := context.WithValue(r.Context(), authmw.ClaimsKey, claims)
	return r.WithContext(ctx)
}

func withRouteID(r *http.Request, id string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	ctx := context.WithValue(r.Context(), chi.RouteCtxKey, rctx)
	return r.WithContext(ctx)
}

func TestRevoke_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeStore{}, NewEventHub())
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/s1", nil)
	req = withRouteID(req, "s1")
	rr := httptest.NewRecorder()
	h.Revoke(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestRevoke_EmptyID(t *testing.T) {
	h := NewHandler(&fakeStore{}, NewEventHub())
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/", nil)
	req = withClaims(req, "u1")
	// no chi route param → chi.URLParam returns ""
	rr := httptest.NewRecorder()
	h.Revoke(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusBadRequest, rr.Body.String())
	}
}

func TestRevoke_StoreError(t *testing.T) {
	store := &fakeStore{revokeByIDErr: errors.New("db down")}
	h := NewHandler(store, NewEventHub())
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/s1", nil)
	req = withClaims(req, "u1")
	req = withRouteID(req, "s1")
	rr := httptest.NewRecorder()
	h.Revoke(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusInternalServerError, rr.Body.String())
	}
}

func TestRevoke_ByID_Success(t *testing.T) {
	store := &fakeStore{}
	h := NewHandler(store, NewEventHub())

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/s1", nil)
	req = withClaims(req, "u1")
	req = withRouteID(req, "s1")
	rr := httptest.NewRecorder()

	h.Revoke(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusNoContent, rr.Body.String())
	}
	if !store.revokeByIDCalled {
		t.Fatal("expected RevokeByID to be called")
	}
	if store.revokeByIDID != "s1" || store.revokeByIDUserID != "u1" {
		t.Fatalf("unexpected revoke args id=%q user=%q", store.revokeByIDID, store.revokeByIDUserID)
	}
}

func TestList_Success(t *testing.T) {
	store := &fakeStore{listForUserResp: []SessionInfo{{ID: "s1"}}}
	h := NewHandler(store, NewEventHub())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
	req = withClaims(req, "u1")
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "raw-refresh-token"})
	rr := httptest.NewRecorder()

	h.List(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if !store.listForUserCalled {
		t.Fatal("expected ListForUser to be called")
	}
	if store.listForUserUserID != "u1" {
		t.Fatalf("unexpected user id %q", store.listForUserUserID)
	}
	if store.listForUserLogin != "login1" {
		t.Fatalf("current login=%q want login1", store.listForUserLogin)
	}

	var payload []SessionInfo
	if err := json.NewDecoder(rr.Body).Decode(&payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if len(payload) != 1 || payload[0].ID != "s1" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestList_StoreError(t *testing.T) {
	store := &fakeStore{listForUserErr: errors.New("db down")}
	h := NewHandler(store, NewEventHub())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
	req = withClaims(req, "u1")
	rr := httptest.NewRecorder()

	h.List(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusInternalServerError, rr.Body.String())
	}
}

func TestList_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeStore{}, NewEventHub())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions", nil)
	rr := httptest.NewRecorder()

	h.List(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestRevoke_ByID_NotFound(t *testing.T) {
	store := &fakeStore{revokeByIDErr: ErrNotFound}
	h := NewHandler(store, NewEventHub())

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions/missing", nil)
	req = withClaims(req, "u1")
	req = withRouteID(req, "missing")
	rr := httptest.NewRecorder()

	h.Revoke(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusNotFound, rr.Body.String())
	}
}

func TestRevokeOthers_KeepsTheLoginOfTheAccessToken(t *testing.T) {
	store := &fakeStore{}
	h := NewHandler(store, NewEventHub())

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions", nil)
	req = withClaims(req, "u1")
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "raw-refresh-token"})
	rr := httptest.NewRecorder()

	h.RevokeOthers(rr, req)

	if rr.Code != http.StatusNoContent {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusNoContent, rr.Body.String())
	}
	if !store.revokeOthersCalled {
		t.Fatal("expected RevokeOtherSessions to be called")
	}
	if store.revokeOthersUserID != "u1" {
		t.Fatalf("unexpected user id %q", store.revokeOthersUserID)
	}
	if store.revokeOthersLogin != "login1" {
		t.Fatalf("login to keep=%q want login1", store.revokeOthersLogin)
	}
}

// The route refuses service tokens before; the handler must not rely on that.
func TestRevokeOthers_FailsWithoutALogin(t *testing.T) {
	store := &fakeStore{}
	h := NewHandler(store, NewEventHub())

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/sessions", nil)
	req = req.WithContext(context.WithValue(req.Context(), authmw.ClaimsKey, &auth.Claims{SubType: auth.SubTypeService}))
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "raw-refresh-token"})
	rr := httptest.NewRecorder()

	h.RevokeOthers(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusBadRequest, rr.Body.String())
	}
	if store.revokeOthersCalled {
		t.Fatal("store should not be called without a login")
	}
}

func TestRevokeOthers_StoreError(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want int
	}{
		{"database down", errors.New("db down"), http.StatusInternalServerError},
		{"own session has ended", ErrNotFound, http.StatusUnauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandler(&fakeStore{revokeOthersErr: tt.err}, NewEventHub())
			rr := httptest.NewRecorder()

			h.RevokeOthers(rr, withClaims(httptest.NewRequest(http.MethodDelete, "/api/v1/sessions", nil), "u1"))

			if rr.Code != tt.want {
				t.Fatalf("status=%d want=%d body=%s", rr.Code, tt.want, rr.Body.String())
			}
		})
	}
}

type noFlushWriter struct {
	h http.Header
	b strings.Builder
	s int
}

func (w *noFlushWriter) Header() http.Header {
	if w.h == nil {
		w.h = make(http.Header)
	}
	return w.h
}

func (w *noFlushWriter) Write(p []byte) (int, error) {
	return w.b.Write(p)
}

func (w *noFlushWriter) WriteHeader(statusCode int) {
	w.s = statusCode
}

func TestEvents_StreamingUnsupported(t *testing.T) {
	h := NewHandler(&fakeStore{}, NewEventHub())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaims(req, "u1")

	w := &noFlushWriter{}
	h.Events(w, req)

	if w.s != http.StatusInternalServerError {
		t.Fatalf("status=%d want=%d body=%s", w.s, http.StatusInternalServerError, w.b.String())
	}
}

func waitForSubscription(t *testing.T, hub *EventHub, userID string) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		hub.mu.Lock()
		count := len(hub.clients[userID])
		hub.mu.Unlock()
		if count > 0 {
			return
		}
	}
	t.Fatalf("timed out waiting for subscription for user %q", userID)
}

func runEventStream(t *testing.T, req *http.Request, hub *EventHub, drive func(rec *httptest.ResponseRecorder, cancel context.CancelFunc)) string {
	t.Helper()
	return runEventStreamWithHandler(t, NewHandler(&fakeStore{}, hub), req, hub, drive)
}

func runEventStreamWithHandler(t *testing.T, h *Handler, req *http.Request, hub *EventHub, drive func(rec *httptest.ResponseRecorder, cancel context.CancelFunc)) string {
	t.Helper()
	// A stream that should have ended by itself is closed and then fails the test.
	ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	rr := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		h.Events(rr, req)
		close(done)
	}()

	waitForSubscription(t, hub, "u1")
	drive(rr, cancel)
	<-done
	return rr.Body.String()
}

func TestEvents_RevokedCurrentSessionEndsStream(t *testing.T) {
	hub := NewEventHub()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaims(req, "u1")
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "raw-refresh-token"})
	body := runEventStream(t, req, hub, func(_ *httptest.ResponseRecorder, _ context.CancelFunc) {
		hub.BroadcastRevoked("u1", "login1")
	})

	if !strings.Contains(body, "data: revoked") {
		t.Fatalf("unexpected stream body: %q", body)
	}
}

func TestEvents_RevokedOtherSessionSendsChange(t *testing.T) {
	hub := NewEventHub()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaims(req, "u1")
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "raw-refresh-token"})
	body := runEventStream(t, req, hub, func(rr *httptest.ResponseRecorder, cancel context.CancelFunc) {
		hub.BroadcastRevoked("u1", "someone-else")
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(rr.Body.String(), "data: change") {
				cancel()
				return
			}
		}
		cancel()
	})

	if !strings.Contains(body, "data: change") {
		t.Fatalf("unexpected stream body: %q", body)
	}
}

func TestEvents_SeveralOtherSessionsRevokedSendsChange(t *testing.T) {
	hub := NewEventHub()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaims(req, "u1")
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "raw-refresh-token"})
	body := runEventStream(t, req, hub, func(rr *httptest.ResponseRecorder, cancel context.CancelFunc) {
		hub.BroadcastRevoked("u1", "someone-else", "another")
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(rr.Body.String(), "data: change") {
				cancel()
				return
			}
		}
		cancel()
	})

	if !strings.Contains(body, "data: change") {
		t.Fatalf("unexpected stream body: %q", body)
	}
}

func TestEvents_OneOfSeveralRevokedSessionsEndsStream(t *testing.T) {
	hub := NewEventHub()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaims(req, "u1")
	req.AddCookie(&http.Cookie{Name: "refresh_token", Value: "raw-refresh-token"})
	body := runEventStream(t, req, hub, func(_ *httptest.ResponseRecorder, _ context.CancelFunc) {
		hub.BroadcastRevoked("u1", "someone-else", "login1")
	})

	if !strings.Contains(body, "data: revoked") {
		t.Fatalf("unexpected stream body: %q", body)
	}
}

func TestEvents_DefaultEventSendsChange(t *testing.T) {
	hub := NewEventHub()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaims(req, "u1")
	body := runEventStream(t, req, hub, func(rr *httptest.ResponseRecorder, cancel context.CancelFunc) {
		hub.Broadcast("u1")
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(rr.Body.String(), "data: change") {
				cancel()
				return
			}
		}
		cancel()
	})

	if !strings.Contains(body, "data: connected") || !strings.Contains(body, "data: change") {
		t.Fatalf("unexpected stream body: %q", body)
	}
}

func TestEvents_RequiresAuth(t *testing.T) {
	h := NewHandler(&fakeStore{}, NewEventHub())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	rr := httptest.NewRecorder()

	h.Events(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusUnauthorized, rr.Body.String())
	}
}

func TestEvents_RevokedAllEndsStream(t *testing.T) {
	hub := NewEventHub()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaims(req, "u1")
	body := runEventStream(t, req, hub, func(_ *httptest.ResponseRecorder, _ context.CancelFunc) {
		hub.BroadcastRevokedAll("u1")
	})

	if !strings.Contains(body, "data: connected") || !strings.Contains(body, "data: revoked") {
		t.Fatalf("unexpected stream body: %q", body)
	}
}

type fakeRevocationChecker struct {
	revokedJTIs map[string]bool
}

func (f *fakeRevocationChecker) IsRevoked(_ context.Context, jti string) bool {
	return f.revokedJTIs[jti]
}

// TestEvents_TokenExpiryEndsStream proves the SSE stream closes once the
// access token that authenticated it expires, instead of running forever on
// a stale token. (ISSUE_LIST #99)
func TestEvents_TokenExpiryEndsStream(t *testing.T) {
	hub := NewEventHub()
	h := NewHandler(&fakeStore{}, hub)
	h.tickInterval = 10 * time.Millisecond

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaimsExpiryAndJTI(req, "u1", "jti-1", time.Now().Add(-time.Second))

	body := runEventStreamWithHandler(t, h, req, hub, func(_ *httptest.ResponseRecorder, _ context.CancelFunc) {
		time.Sleep(50 * time.Millisecond)
	})

	if !strings.Contains(body, "data: expired") {
		t.Fatalf("expected stream to close with an 'expired' event, got: %q", body)
	}
}

// TestEvents_RevokedJTIEndsStream proves the SSE stream closes once the
// authenticating token's JTI is blocklisted (e.g. by logout) mid-stream.
// (ISSUE_LIST #99)
func TestEvents_RevokedJTIEndsStream(t *testing.T) {
	hub := NewEventHub()
	h := NewHandler(&fakeStore{}, hub)
	h.tickInterval = 10 * time.Millisecond
	h.SetRevocationChecker(&fakeRevocationChecker{revokedJTIs: map[string]bool{"jti-1": true}})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaimsExpiryAndJTI(req, "u1", "jti-1", time.Now().Add(time.Hour))

	body := runEventStreamWithHandler(t, h, req, hub, func(_ *httptest.ResponseRecorder, _ context.CancelFunc) {
		time.Sleep(50 * time.Millisecond)
	})

	if !strings.Contains(body, "data: revoked") {
		t.Fatalf("expected stream to close with a 'revoked' event, got: %q", body)
	}
}

// TestEvents_ValidTokenSurvivesTicksWithoutRevocationChecker proves a
// non-expired, non-revoked token keeps the stream alive across ticks, and
// that a nil revocation checker (no auth service wired) never panics.
func TestEvents_ValidTokenSurvivesTicksWithoutRevocationChecker(t *testing.T) {
	hub := NewEventHub()
	h := NewHandler(&fakeStore{}, hub)
	h.tickInterval = 10 * time.Millisecond

	req := httptest.NewRequest(http.MethodGet, "/api/v1/sessions/events", nil)
	req = withClaimsExpiryAndJTI(req, "u1", "jti-1", time.Now().Add(time.Hour))

	body := runEventStreamWithHandler(t, h, req, hub, func(_ *httptest.ResponseRecorder, cancel context.CancelFunc) {
		time.Sleep(50 * time.Millisecond)
		cancel()
	})

	if strings.Contains(body, "data: expired") || strings.Contains(body, "data: revoked") {
		t.Fatalf("valid, non-revoked token should not close the stream: %q", body)
	}
	if !strings.Contains(body, ": keepalive") {
		t.Fatalf("expected at least one keepalive tick: %q", body)
	}
}
