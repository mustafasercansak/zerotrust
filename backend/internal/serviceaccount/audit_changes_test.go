package serviceaccount

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/zerotrust/backend/internal/audit"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/pkg/middleware"
)

type auditSink struct{ metadata map[string]any }

func (s *auditSink) Log(_ context.Context, e audit.Entry) error {
	s.metadata = e.Metadata
	return nil
}

func (s *auditSink) serve(t *testing.T, handler http.HandlerFunc, method, path, body string) {
	t.Helper()
	req := requestWithURLParam(httptest.NewRequest(method, path, strings.NewReader(body)), "id", "sa1")
	req = req.WithContext(context.WithValue(req.Context(), middleware.ClaimsKey, &auth.Claims{UserID: "admin-1"}))
	rr := httptest.NewRecorder()
	middleware.AuditLog(s)(handler).ServeHTTP(rr, req)
	if rr.Code >= 300 {
		t.Fatalf("%s %s: status=%d: %s", method, path, rr.Code, rr.Body.String())
	}
}

func TestServiceAccountChanges_AreAudited(t *testing.T) {
	svc := &fakeServiceAccountService{current: &ServiceAccount{
		ID: "sa1", Name: "bot", ClientID: "svc_1", IsActive: true, Scopes: []string{"users:read"},
	}}
	h := &Handler{svc: svc, hub: NewEventHub()}
	sink := &auditSink{}
	const base = "/api/v1/admin/service-accounts"

	sink.serve(t, h.Create, http.MethodPost, base, `{"name":"bot","scopes":["users:read"]}`)
	if svc.createdBy != "admin-1" {
		t.Errorf("created_by=%q, want the caller", svc.createdBy)
	}
	if sink.metadata["client_id"] != "svc_1" {
		t.Errorf("create: metadata=%v, want the client_id", sink.metadata)
	}

	sink.serve(t, h.Update, http.MethodPatch, base+"/sa1", `{"name":"bot","scopes":["users:read","audit:read"],"is_active":true,"dpop_required":true}`)
	want := map[string]any{
		"scopes":        map[string]any{"old": []string{"users:read"}, "new": []string{"users:read", "audit:read"}},
		"dpop_required": map[string]any{"old": false, "new": true},
	}
	if !reflect.DeepEqual(sink.metadata["changes"], want) {
		t.Errorf("update: changes=%v, want %v", sink.metadata["changes"], want)
	}

	sink.serve(t, h.SetStatus, http.MethodPatch, base+"/sa1/status", `{"is_active":false}`)
	want = map[string]any{"is_active": map[string]any{"old": true, "new": false}}
	if !reflect.DeepEqual(sink.metadata["changes"], want) {
		t.Errorf("status: changes=%v, want %v", sink.metadata["changes"], want)
	}

	sink.serve(t, h.RotateSecret, http.MethodPost, base+"/sa1/rotate", `{"revoke_old_secret":true}`)
	if sink.metadata["revoke_old_secret"] != true {
		t.Errorf("rotate: metadata=%v", sink.metadata)
	}

	sink.serve(t, h.Revoke, http.MethodDelete, base+"/sa1", "")
	if deleted, _ := sink.metadata["deleted"].(map[string]any); deleted["name"] != "bot" {
		t.Errorf("delete: metadata=%v, want what was deleted", sink.metadata)
	}
}
