package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/zerotrust/backend/internal/audit"
	"github.com/zerotrust/backend/internal/user"
	"github.com/zerotrust/backend/pkg/middleware"
)

type auditSink struct{ metadata map[string]any }

func (s *auditSink) Log(_ context.Context, e audit.Entry) error {
	s.metadata = e.Metadata
	return nil
}

func TestUserChanges_AreAuditedWithOldAndNewValue(t *testing.T) {
	mgr := &mockUserManager{findByIDUser: &user.User{ID: "u2", Roles: []string{"viewer"}, IsActive: true}}
	h := NewHandler(mgr, nil, nil, nil)
	for _, tc := range []struct {
		name, method, path, body, field string
		handler                         http.HandlerFunc
		want                            any
	}{
		{"roles", http.MethodPatch, "/api/v1/admin/users/u2/roles", `{"roles":["auditor"]}`, "changes", h.UpdateRoles,
			map[string]any{"roles": map[string]any{"old": []string{"viewer"}, "new": []string{"auditor"}}}},
		{"status", http.MethodPatch, "/api/v1/admin/users/u2/status", `{"is_active":false}`, "changes", h.SetStatus,
			map[string]any{"is_active": map[string]any{"old": true, "new": false}}},
		{"bulk status", http.MethodPost, "/api/v1/admin/users/bulk-status", `{"user_ids":["u2","u3"],"is_active":false}`, "user_ids", h.BulkSetStatus,
			[]string{"u2", "u3"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sink := &auditSink{}
			req := withURLParam(httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)), "id", "u2")
			rr := httptest.NewRecorder()
			middleware.AuditLog(sink)(tc.handler).ServeHTTP(rr, req)
			if rr.Code != http.StatusNoContent {
				t.Fatalf("status=%d: %s", rr.Code, rr.Body.String())
			}
			if !reflect.DeepEqual(sink.metadata[tc.field], tc.want) {
				t.Errorf("%s=%v, want %v", tc.field, sink.metadata[tc.field], tc.want)
			}
		})
	}
}
