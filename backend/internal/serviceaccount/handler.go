package serviceaccount

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/pkg/middleware"
)

type Handler struct {
	svc     serviceAccountService
	hub     *EventHub
	authSvc *auth.Service
}

type serviceAccountService interface {
	Create(ctx context.Context, name, createdBy string, caller *auth.Claims, scopes []string, expiresAt *time.Time, dpopRequired bool) (*ServiceAccount, string, error)
	Update(ctx context.Context, id, name string, caller *auth.Claims, scopes []string, expiresAt *time.Time, active bool, dpopRequired *bool) (*ServiceAccount, error)
	Get(ctx context.Context, id string) (*ServiceAccount, error)
	List(ctx context.Context, p ListParams) (ListResult, error)
	Revoke(ctx context.Context, id string) error
	SetActive(ctx context.Context, id string, active bool) error
	RotateSecret(ctx context.Context, id string, caller *auth.Claims, revokeOld bool) (*ServiceAccount, string, error)
}

func NewHandler(svc *Service, hub *EventHub, authSvc *auth.Service) *Handler {
	return &Handler{svc: svc, hub: hub, authSvc: authSvc}
}

type saResponse struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	ClientID  string   `json:"client_id"`
	IsActive  bool     `json:"is_active"`
	Scopes    []string `json:"scopes"`
	CreatedAt string   `json:"created_at"`
	ExpiresAt *string  `json:"expires_at"`
	// DPoPRequired: tokens are only issued with a DPoP proof.
	DPoPRequired bool `json:"dpop_required"`
}

// createResponse is returned only on creation — includes the plaintext secret shown once.
type createResponse struct {
	saResponse
	ClientSecret string `json:"client_secret"`
}

func toResponse(sa *ServiceAccount) saResponse {
	scopes := sa.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	var expiresAt *string
	if sa.ExpiresAt != nil {
		s := sa.ExpiresAt.Format("2006-01-02T15:04:05Z")
		expiresAt = &s
	}
	return saResponse{
		ID:        sa.ID,
		Name:      sa.Name,
		ClientID:  sa.ClientID,
		IsActive:  sa.IsActive,
		Scopes:    scopes,
		CreatedAt: sa.CreatedAt.Format("2006-01-02T15:04:05Z"),
		ExpiresAt: expiresAt,

		DPoPRequired: sa.DPoPRequired,
	}
}

type pagedSAResponse struct {
	Data  []saResponse `json:"data"`
	Total int          `json:"total"`
}

// GET /api/v1/admin/service-accounts?limit=25&offset=0&sort_by=name&sort_dir=asc&name=foo&status=active
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	result, err := h.svc.List(r.Context(), ListParams{
		Limit:   queryInt(q.Get("limit"), 25),
		Offset:  queryInt(q.Get("offset"), 0),
		SortBy:  q.Get("sort_by"),
		SortDir: q.Get("sort_dir"),
		Name:    q.Get("name"),
		Status:  q.Get("status"),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	data := make([]saResponse, len(result.Accounts))
	for i, sa := range result.Accounts {
		data[i] = toResponse(sa)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(pagedSAResponse{Data: data, Total: result.Total})
}

type createRequest struct {
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	ExpiresAt *string  `json:"expires_at"`

	DPoPRequired bool `json:"dpop_required"`
}

type updateRequest struct {
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	ExpiresAt *string  `json:"expires_at"`
	IsActive  bool     `json:"is_active"`

	// Absent keeps the stored value, so older clients do not switch it off.
	DPoPRequired *bool `json:"dpop_required"`
}

// auditChanges records the fields in which after differs from before.
func auditChanges(ctx context.Context, before, after *ServiceAccount) {
	b, a := toResponse(before), toResponse(after)
	for _, f := range []struct {
		name     string
		old, new any
	}{
		{"name", b.Name, a.Name},
		{"is_active", b.IsActive, a.IsActive},
		{"scopes", b.Scopes, a.Scopes},
		{"expires_at", b.ExpiresAt, a.ExpiresAt},
		{"dpop_required", b.DPoPRequired, a.DPoPRequired},
	} {
		if !reflect.DeepEqual(f.old, f.new) {
			middleware.SetAuditChange(ctx, f.name, f.old, f.new)
		}
	}
}

// POST /api/v1/admin/service-accounts
func (h *Handler) Create(w http.ResponseWriter, r *http.Request) {
	var req createRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	var expiresAt *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt != "" {
		t, err := time.Parse("2006-01-02", *req.ExpiresAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_expires_at")
			return
		}
		// Set to end of day UTC so the full selected date is valid
		eod := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC)
		expiresAt = &eod
	}

	caller := middleware.ClaimsFrom(r.Context())
	createdBy := ""
	if caller != nil {
		createdBy = caller.UserID // empty for a service account
	}
	sa, secret, err := h.svc.Create(r.Context(), req.Name, createdBy, caller, req.Scopes, expiresAt, req.DPoPRequired)
	if err != nil {
		switch {
		case errors.Is(err, ErrNameTaken):
			writeError(w, http.StatusConflict, "name_taken")
		case errors.Is(err, ErrUnknownScope):
			writeError(w, http.StatusUnprocessableEntity, "unknown_scope")
		case errors.Is(err, ErrForbiddenScope):
			writeError(w, http.StatusForbidden, "forbidden_scope")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}

	auditChanges(r.Context(), &ServiceAccount{}, sa)
	if extras := middleware.AuditExtrasFrom(r.Context()); extras != nil {
		extras.Set("client_id", sa.ClientID)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(createResponse{
		saResponse:   toResponse(sa),
		ClientSecret: secret,
	})
}

// PATCH /api/v1/admin/service-accounts/{id} — edits metadata and scopes.
// client_id and secret are immutable; secret rotation should be a separate flow.
func (h *Handler) Update(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req updateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Name == "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}

	var expiresAt *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt != "" {
		t, err := time.Parse("2006-01-02", *req.ExpiresAt)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_expires_at")
			return
		}
		eod := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, time.UTC)
		expiresAt = &eod
	}

	caller := middleware.ClaimsFrom(r.Context())
	before, beforeErr := h.svc.Get(r.Context(), id)
	sa, err := h.svc.Update(r.Context(), id, req.Name, caller, req.Scopes, expiresAt, req.IsActive, req.DPoPRequired)
	if err != nil {
		switch {
		case errors.Is(err, ErrNameTaken):
			writeError(w, http.StatusConflict, "name_taken")
		case errors.Is(err, ErrNotFound):
			writeError(w, http.StatusNotFound, "not_found")
		case errors.Is(err, ErrUnknownScope):
			writeError(w, http.StatusUnprocessableEntity, "unknown_scope")
		case errors.Is(err, ErrForbiddenScope):
			writeError(w, http.StatusForbidden, "forbidden_scope")
		default:
			writeError(w, http.StatusInternalServerError, "internal_error")
		}
		return
	}
	if beforeErr == nil {
		auditChanges(r.Context(), before, sa)
	}
	h.hub.Broadcast()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(toResponse(sa))
}

// DELETE /api/v1/admin/service-accounts/{id} — permanently removes the account
func (h *Handler) Revoke(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if before, err := h.svc.Get(r.Context(), id); err == nil {
		// The row is gone afterwards, so the record keeps what it was.
		if extras := middleware.AuditExtrasFrom(r.Context()); extras != nil {
			extras.Set("deleted", map[string]any{"name": before.Name, "client_id": before.ClientID, "scopes": before.Scopes})
		}
	}
	if err := h.svc.Revoke(r.Context(), id); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// PATCH /api/v1/admin/service-accounts/{id}/status — toggles is_active
func (h *Handler) SetStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req struct {
		IsActive bool `json:"is_active"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	before, beforeErr := h.svc.Get(r.Context(), id)
	if err := h.svc.SetActive(r.Context(), id, req.IsActive); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	if beforeErr == nil {
		middleware.SetAuditChange(r.Context(), "is_active", before.IsActive, req.IsActive)
	}
	w.WriteHeader(http.StatusNoContent)
}

// GET /api/v1/admin/service-accounts/events — SSE stream. Registered inside
// the same authenticated route group as every other /admin/service-accounts
// endpoint, so the standard Authenticate + RequirePermission middleware chain
// runs before this handler: signature/expiry validation, EvaluateAccess
// (revocation, inactive-user/service-account, IP/country/device policy), and
// DPoP proof verification for DPoP-bound tokens all apply here exactly as
// they do on every other protected route. Previously this route sat outside
// that group and only checked signature/expiry + a raw permission string,
// skipping all of the above. (ISSUE_LIST #109)
func (h *Handler) Events(w http.ResponseWriter, r *http.Request) {
	claims := middleware.ClaimsFrom(r.Context())
	if claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	middleware.KeepStreamOpen(w)
	fmt.Fprintf(w, "data: connected\n\n")
	flusher.Flush()

	ch, unsub := h.hub.Subscribe()
	defer unsub()

	// Bound the stream lifetime to the token's expiry.
	ctx, cancel := context.WithDeadline(r.Context(), claims.ExpiresAt.Time)
	defer cancel()

	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if h.authSvc.IsRevoked(ctx, claims.ID) {
				fmt.Fprintf(w, "data: revoked\n\n")
				flusher.Flush()
				return
			}
		case <-ch:
			fmt.Fprintf(w, "data: change\n\n")
			flusher.Flush()
		}
	}
}

func writeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code})
}

func queryInt(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n >= 0 {
		return n
	}
	return def
}

// POST /api/v1/admin/service-accounts/{id}/rotate
func (h *Handler) RotateSecret(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// The body is optional.
	var req struct {
		RevokeOldSecret bool `json:"revoke_old_secret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if extras := middleware.AuditExtrasFrom(r.Context()); extras != nil {
		extras.Set("revoke_old_secret", req.RevokeOldSecret)
	}
	sa, secret, err := h.svc.RotateSecret(r.Context(), id, middleware.ClaimsFrom(r.Context()), req.RevokeOldSecret)
	if err != nil {
		if errors.Is(err, ErrForbiddenScope) {
			writeError(w, http.StatusForbidden, "forbidden_scope")
			return
		}
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal_error")
		return
	}
	h.hub.Broadcast()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(createResponse{
		saResponse:   toResponse(sa),
		ClientSecret: secret,
	})
}
