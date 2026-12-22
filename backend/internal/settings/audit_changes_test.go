package settings

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/zerotrust/backend/internal/audit"
	"github.com/zerotrust/backend/pkg/middleware"
)

type auditSink struct{ metadata map[string]any }

func (s *auditSink) Log(_ context.Context, e audit.Entry) error {
	s.metadata = e.Metadata
	return nil
}

func TestUpdate_AuditsOldAndNewValuesWithoutWebhookSecrets(t *testing.T) {
	store := &mockSettingsStore{allResult: map[string]string{
		"max_login_attempts": "5", "global_mfa_required": "true", "webhook_url": "https://hooks.example.com/old-secret",
	}}
	sink := &auditSink{}
	req := httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings", strings.NewReader(
		`{"max_login_attempts":"10","global_mfa_required":"true","webhook_url":"https://hooks.example.com/new-secret?token=abc"}`))
	rr := httptest.NewRecorder()
	middleware.AuditLog(sink)(http.HandlerFunc(NewHandler(store, nil).Update)).ServeHTTP(rr, req)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("status=%d: %s", rr.Code, rr.Body.String())
	}
	want := map[string]any{
		"max_login_attempts": map[string]any{"old": "5", "new": "10"},
		"webhook_url":        map[string]any{"old": "https://hooks.example.com/(hidden)", "new": "https://hooks.example.com/(hidden)"},
	}
	if !reflect.DeepEqual(sink.metadata["changes"], want) {
		t.Errorf("changes=%v, want %v (unchanged settings are left out)", sink.metadata["changes"], want)
	}
}

// The record of a failed update must not claim changes that were never stored.
func TestUpdate_DoesNotAuditValuesThatWereNotStored(t *testing.T) {
	store := &mockSettingsStore{allResult: map[string]string{"max_login_attempts": "5"}, setErr: errors.New("connection lost")}
	sink := &auditSink{}
	rr := httptest.NewRecorder()
	middleware.AuditLog(sink)(http.HandlerFunc(NewHandler(store, nil).Update)).ServeHTTP(rr,
		httptest.NewRequest(http.MethodPatch, "/api/v1/admin/settings", strings.NewReader(`{"max_login_attempts":"10"}`)))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d", rr.Code)
	}
	if changes := sink.metadata["changes"]; changes != nil {
		t.Errorf("changes=%v although nothing was stored", changes)
	}
}
