package admin

import (
	"context"
	"errors"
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
	mgr := &mockUserManager{
		findByIDUser:        &user.User{ID: "u2", Roles: []string{"viewer"}, IsActive: true},
		bulkSetActiveBefore: map[string]bool{"u2": true, "u3": false},
	}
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
		{"bulk status, old values", http.MethodPost, "/api/v1/admin/users/bulk-status", `{"user_ids":["u2","u3"],"is_active":false}`, "changes", h.BulkSetStatus,
			map[string]any{"is_active": map[string]any{"old": map[string]bool{"u2": true, "u3": false}, "new": false}}},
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

func TestUserChanges_FailedOnesAreNotAuditedAsChanges(t *testing.T) {
	failed := errors.New("connection lost")
	mgr := &mockUserManager{
		findByIDUser: &user.User{ID: "u2", Roles: []string{"viewer"}, IsActive: true},
		setRolesErr:  failed, setActiveErr: failed, bulkSetActiveErr: failed,
	}
	h := NewHandler(mgr, nil, nil, nil)
	for name, tc := range map[string]struct {
		handler http.HandlerFunc
		body    string
	}{
		"roles":  {h.UpdateRoles, `{"roles":["auditor"]}`},
		"status": {h.SetStatus, `{"is_active":false}`},
		"bulk":   {h.BulkSetStatus, `{"user_ids":["u2"],"is_active":false}`},
	} {
		sink := &auditSink{}
		req := withURLParam(httptest.NewRequest(http.MethodPost, "/api/v1/admin/users/bulk-status", strings.NewReader(tc.body)), "id", "u2")
		rr := httptest.NewRecorder()
		middleware.AuditLog(sink)(tc.handler).ServeHTTP(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("%s: status=%d", name, rr.Code)
		}
		if changes := sink.metadata["changes"]; changes != nil {
			t.Errorf("%s: changes=%v although nothing was stored", name, changes)
		}
	}
}
