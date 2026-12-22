package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/zerotrust/backend/internal/audit"
)

type changeLogger struct{ entries []audit.Entry }

func (l *changeLogger) Log(_ context.Context, e audit.Entry) error {
	l.entries = append(l.entries, e)
	return nil
}

func TestAuditLog_RecordsOldAndNewValues(t *testing.T) {
	log := &changeLogger{}
	h := AuditLog(log)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetAuditChange(r.Context(), "roles", []string{"viewer"}, []string{"admin"})
		SetAuditChange(r.Context(), "is_active", true, false)
	}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPatch, "/api/v1/admin/users/u1/roles", nil))

	want := map[string]any{
		"roles":     map[string]any{"old": []string{"viewer"}, "new": []string{"admin"}},
		"is_active": map[string]any{"old": true, "new": false},
	}
	if len(log.entries) != 1 || !reflect.DeepEqual(log.entries[0].Metadata["changes"], want) {
		t.Errorf("entries=%+v, want changes %v", log.entries, want)
	}
	SetAuditChange(context.Background(), "x", 1, 2) // outside a request: no panic
}

// These requests are written before the response is sent and can raise an alert.
func TestAuditEvents_BulkStatusAndSecretRotationAreCritical(t *testing.T) {
	for path, action := range map[string]string{
		"/api/v1/admin/users/bulk-status":           "admin.user.bulk_status_update",
		"/api/v1/admin/service-accounts/sa1/rotate": "service_account.secret_rotate",
	} {
		if got := auditEventFor(http.MethodPost, path); got.action != action || !got.critical {
			t.Errorf("%s: %+v, want critical %s", path, got, action)
		}
	}
}
