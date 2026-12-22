package webauthn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/internal/user"
	authmw "github.com/zerotrust/backend/pkg/middleware"
)

// service is the subset of *Service used by registration/management endpoints.
type service interface {
	BeginRegistration(ctx context.Context, userID, name, displayName string) (json.RawMessage, error)
	FinishRegistration(ctx context.Context, userID string, generation int64, name, displayName, credName string, responseBody []byte) error
	ListCredentials(ctx context.Context, userID string) ([]CredentialMeta, error)
	DeleteCredential(ctx context.Context, id, userID string) error
	RenameCredential(ctx context.Context, id, userID, name string) error
	BeginLogin(ctx context.Context, userID, name, displayName, ceremony string) (json.RawMessage, error)
	FinishLogin(ctx context.Context, userID, name, displayName, ceremony string, responseBody []byte) error
}

type notifier interface {
	SendSecurityAlert(ctx context.Context, to, alertType, ipAddress, location, details string) error
}

type Handler struct {
	svc          service
	notif        notifier
	rdb          *redis.Client
	stepUpWindow time.Duration
}

func NewHandler(svc service) *Handler {
	return &Handler{svc: svc}
}

func (h *Handler) ConfigureNotifier(n notifier) {
	h.notif = n
}

// ConfigureStepUp enables confirming sensitive actions with a passkey. The proof
// is stored in rdb and stays valid for window.
func (h *Handler) ConfigureStepUp(rdb *redis.Client, window time.Duration) {
	h.rdb = rdb
	h.stepUpWindow = window
}

// clientIP returns the real client IP, which TrustedClientIP middleware has
// already resolved from proxy headers and written back into r.RemoteAddr.
func clientIP(r *http.Request) string {
	return authmw.ClientIP(r)
}

// POST /api/v1/webauthn/register/begin — start passkey registration.
func (h *Handler) RegisterBegin(w http.ResponseWriter, r *http.Request) {
	claims := authmw.ClaimsFrom(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	options, err := h.svc.BeginRegistration(r.Context(), claims.UserID, claims.Email, claims.Email)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(options)
}

// POST /api/v1/webauthn/register/finish — verify attestation and store the passkey.
// Body: {"name":"My YubiKey","credential":{...attestation response...}}
func (h *Handler) RegisterFinish(w http.ResponseWriter, r *http.Request) {
	claims := authmw.ClaimsFrom(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	var req struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey"
	}
	if len([]rune(name)) > 100 {
		name = string([]rune(name)[:100])
	}

	err := h.svc.FinishRegistration(r.Context(), claims.UserID, claims.Generation, claims.Email, claims.Email, name, req.Credential)
	switch {
	case err == nil:
		if h.notif != nil {
			_ = h.notif.SendSecurityAlert(r.Context(), claims.Email,
				"passkey_registered", clientIP(r), "Unknown",
				"A new passkey named \""+name+"\" was registered on your account.")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	case errors.Is(err, user.ErrSignedOut):
		writeError(w, http.StatusUnauthorized, "unauthorized")
	case errors.Is(err, ErrCredentialInUse):
		writeError(w, http.StatusConflict, "credential_already_registered")
	case errors.Is(err, ErrSessionNotFound):
		writeError(w, http.StatusBadRequest, "ceremony_expired")
	case errors.Is(err, ErrHardwareAttestationRequired):
		writeError(w, http.StatusBadRequest, "hardware_attestation_required")
	default:
		writeError(w, http.StatusBadRequest, "invalid_credential")
	}
}

// stepUpCeremony ties a confirmation to the session it was started in. The login
// ID stays the same when the session is refreshed between the two calls, unlike
// its tokens.
func stepUpCeremony(claims *auth.Claims) string {
	return "step-up:" + claims.LoginID
}

// POST /api/v1/webauthn/step-up/begin — start confirming the signed-in user with
// one of their passkeys before a sensitive action.
func (h *Handler) StepUpBegin(w http.ResponseWriter, r *http.Request) {
	claims := authmw.ClaimsFrom(r.Context())
	if claims == nil || claims.LoginID == "" { // no session a proof could belong to
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	options, err := h.svc.BeginLogin(r.Context(), claims.UserID, claims.Email, claims.Email, stepUpCeremony(claims))
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/json")
		w.Write(options)
	case errors.Is(err, ErrNoCredentials):
		writeError(w, http.StatusBadRequest, "no_passkey")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

// POST /api/v1/webauthn/step-up/finish — verify the assertion and mark this
// session as recently confirmed, exactly like POST /api/v1/mfa/step-up.
// Body: {"credential":{...assertion response...},"reason":"..."}
func (h *Handler) StepUpFinish(w http.ResponseWriter, r *http.Request) {
	claims := authmw.ClaimsFrom(r.Context())
	if claims == nil || claims.LoginID == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if h.rdb == nil {
		writeError(w, http.StatusServiceUnavailable, "mfa_unavailable")
		return
	}
	var req struct {
		Credential json.RawMessage `json:"credential"`
		Reason     string          `json:"reason,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Credential) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	if err := h.svc.FinishLogin(r.Context(), claims.UserID, claims.Email, claims.Email, stepUpCeremony(claims), req.Credential); err != nil {
		code := "invalid_credential"
		if errors.Is(err, ErrSessionNotFound) {
			code = "ceremony_expired"
		}
		writeError(w, http.StatusBadRequest, code)
		return
	}
	if req.Reason != "" {
		if extras := authmw.AuditExtrasFrom(r.Context()); extras != nil {
			extras.Set("step_up_for", req.Reason)
		}
	}
	if err := authmw.MarkRecentMFA(r.Context(), h.rdb, claims, h.stepUpWindow); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]bool{"ok": true})
}

// GET /api/v1/webauthn/credentials — list the user's registered passkeys.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	claims := authmw.ClaimsFrom(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	creds, err := h.svc.ListCredentials(r.Context(), claims.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"credentials": creds})
}

// DELETE /api/v1/webauthn/credentials/{id} — remove one of the user's passkeys.
func (h *Handler) Delete(w http.ResponseWriter, r *http.Request) {
	claims := authmw.ClaimsFrom(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := chi.URLParam(r, "id")
	err := h.svc.DeleteCredential(r.Context(), id, claims.UserID)
	switch {
	case err == nil:
		if h.notif != nil {
			_ = h.notif.SendSecurityAlert(r.Context(), claims.Email,
				"passkey_removed", clientIP(r), "Unknown",
				"A passkey was removed from your account.")
		}
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

// PATCH /api/v1/webauthn/credentials/{id} — rename one of the user's passkeys.
func (h *Handler) Rename(w http.ResponseWriter, r *http.Request) {
	claims := authmw.ClaimsFrom(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := chi.URLParam(r, "id")
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name_cannot_be_empty")
		return
	}

	err := h.svc.RenameCredential(r.Context(), id, claims.UserID, name)
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]bool{"ok": true})
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found")
	default:
		writeError(w, http.StatusInternalServerError, "internal_error")
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code})
}
