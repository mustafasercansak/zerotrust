package mfa

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/internal/user"
	authmw "github.com/zerotrust/backend/pkg/middleware"
)

type mockMFAService struct {
	setupOTP        string
	setupSecret     string
	setupCodes      []string
	setupErr        error
	verifyErr       error
	disableErr      error
	enabled         bool
	enabledErr      error
	validateOK      bool
	regenerateCodes []string
	regenerateErr   error
}

func (m *mockMFAService) Setup(context.Context, string, int64, string, string) (string, string, []string, error) {
	if m.setupErr != nil {
		return "", "", nil, m.setupErr
	}
	return m.setupOTP, m.setupSecret, m.setupCodes, nil
}

func (m *mockMFAService) VerifyAndEnable(context.Context, string, int64, string, string) error {
	return m.verifyErr
}

func (m *mockMFAService) Disable(context.Context, string, string) error {
	return m.disableErr
}

func (m *mockMFAService) IsEnabled(context.Context, string) (bool, error) {
	return m.enabled, m.enabledErr
}

func (m *mockMFAService) Validate(context.Context, string, string) bool {
	return m.validateOK
}

func (m *mockMFAService) ValidateStepUp(context.Context, string, string) bool {
	return m.validateOK
}

func (m *mockMFAService) RegenerateRecoveryCodes(context.Context, string) ([]string, error) {
	if m.regenerateErr != nil {
		return nil, m.regenerateErr
	}
	return m.regenerateCodes, nil
}

func withMFAClaims(req *http.Request) *http.Request {
	claims := &auth.Claims{UserID: "u1", LoginID: "login1", Email: "u1@example.com"}
	ctx := context.WithValue(req.Context(), authmw.ClaimsKey, claims)
	return req.WithContext(ctx)
}

func TestMFAHandlerSetup(t *testing.T) {
	t.Run("unauthorized", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", nil)
		rr := httptest.NewRecorder()
		h.Setup(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusUnauthorized)
		}
	})

	t.Run("invalid json", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString("{bad")))
		rr := httptest.NewRecorder()
		h.Setup(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("invalid code", func(t *testing.T) {
		h := NewHandler(&mockMFAService{setupErr: errors.New("invalid_code")}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString(`{"current_code":"000000"}`)))
		rr := httptest.NewRecorder()
		h.Setup(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("success", func(t *testing.T) {
		h := NewHandler(&mockMFAService{setupOTP: "otpauth://", setupSecret: "ABC", setupCodes: []string{"c1"}}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString(`{}`)))
		rr := httptest.NewRecorder()
		h.Setup(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusOK)
		}
	})
}

func TestMFAHandlerVerifyDisableStatus(t *testing.T) {
	t.Run("verify invalid request", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{}`)))
		rr := httptest.NewRecorder()
		h.Verify(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("verify invalid code", func(t *testing.T) {
		h := NewHandler(&mockMFAService{verifyErr: errors.New("bad")}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{"code":"111111"}`)))
		rr := httptest.NewRecorder()
		h.Verify(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("disable invalid code", func(t *testing.T) {
		h := NewHandler(&mockMFAService{disableErr: errors.New("bad")}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/disable", bytes.NewBufferString(`{"code":"111111"}`)))
		rr := httptest.NewRecorder()
		h.Disable(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("status success", func(t *testing.T) {
		h := NewHandler(&mockMFAService{enabled: true}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodGet, "/api/v1/mfa/status", nil))
		rr := httptest.NewRecorder()
		h.Status(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusOK)
		}
	})
}

func TestMFAHandlerStepUpGuards(t *testing.T) {
	t.Run("unauthorized", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", nil)
		rr := httptest.NewRecorder()
		h.StepUp(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusUnauthorized)
		}
	})

	t.Run("service unavailable without redis", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", bytes.NewBufferString(`{"code":"111111"}`)))
		rr := httptest.NewRecorder()
		h.StepUp(rr, req)
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusServiceUnavailable)
		}
	})
}

func TestMFAHandlerVerify_AuthAndSuccess(t *testing.T) {
	t.Run("unauthorized", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{"code":"123456"}`))
		rr := httptest.NewRecorder()
		h.Verify(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusUnauthorized)
		}
	})

	t.Run("success", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{"code":"123456"}`)))
		rr := httptest.NewRecorder()
		h.Verify(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusOK)
		}
	})
}

func TestMFAHandlerDisable_AllPaths(t *testing.T) {
	t.Run("unauthorized", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mfa/disable", bytes.NewBufferString(`{"code":"123456"}`))
		rr := httptest.NewRecorder()
		h.Disable(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusUnauthorized)
		}
	})

	t.Run("bad json", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/disable", bytes.NewBufferString("{bad")))
		rr := httptest.NewRecorder()
		h.Disable(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("empty code", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/disable", bytes.NewBufferString(`{"code":""}`)))
		rr := httptest.NewRecorder()
		h.Disable(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("success", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/disable", bytes.NewBufferString(`{"code":"123456"}`)))
		rr := httptest.NewRecorder()
		h.Disable(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusOK)
		}
	})
}

func TestMFAHandlerStatus_UnknownStateIsAnError(t *testing.T) {
	h := NewHandler(&mockMFAService{enabledErr: errors.New("database down")}, nil, 0)
	rr := httptest.NewRecorder()
	h.Status(rr, withMFAClaims(httptest.NewRequest(http.MethodGet, "/api/v1/mfa/status", nil)))
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusInternalServerError)
	}
}

func TestMFAHandlerStatus_Unauthorized(t *testing.T) {
	h := NewHandler(&mockMFAService{}, nil, 0)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/mfa/status", nil)
	rr := httptest.NewRecorder()
	h.Status(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusUnauthorized)
	}
}

func TestMFAHandlerSetup_CurrentCodeRequired(t *testing.T) {
	h := NewHandler(&mockMFAService{setupErr: errors.New("current_code_required")}, nil, 0)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString(`{}`)))
	rr := httptest.NewRecorder()
	h.Setup(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
	}
}

func TestMFAHandlerSetup_InternalError(t *testing.T) {
	h := NewHandler(&mockMFAService{setupErr: errors.New("database down")}, nil, 0)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString(`{}`)))
	rr := httptest.NewRecorder()
	h.Setup(rr, req)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusInternalServerError)
	}
}

func TestMFAHandlerStepUp_Success(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	h := NewHandler(&mockMFAService{validateOK: true}, rdb, time.Minute)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", bytes.NewBufferString(`{"code":"123456"}`)))
	rr := httptest.NewRecorder()

	h.StepUp(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	var resp map[string]bool
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil || !resp["ok"] {
		t.Fatalf("unexpected body: %s", rr.Body.String())
	}
}

// TestMFAHandlerSetup_BruteForceLockout mirrors the Disable lockout tests:
// N consecutive current-code failures lock further /mfa/setup attempts for the
// cooldown window (#87).
func TestMFAHandlerSetup_BruteForceLockout(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	h := NewHandler(&mockMFAService{setupErr: errors.New("invalid_code")}, rdb, time.Minute)
	for i := 0; i < mfaMaxFailedAttempts; i++ {
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString(`{"current_code":"000000"}`)))
		rr := httptest.NewRecorder()
		h.Setup(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: status=%d want=%d", i+1, rr.Code, http.StatusBadRequest)
		}
	}

	// The next attempt is locked out, even with a service that would succeed.
	h = NewHandler(&mockMFAService{setupOTP: "otpauth://", setupSecret: "ABC", setupCodes: []string{"c1"}}, rdb, time.Minute)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString(`{"current_code":"123456"}`)))
	rr := httptest.NewRecorder()
	h.Setup(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusTooManyRequests)
	}

	// current_code_required is not a failed guess and must not count towards
	// the lockout: a fresh user key still allows attempts.
	fresh := NewHandler(&mockMFAService{setupErr: errors.New("current_code_required")}, rdb, time.Minute)
	req = withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/setup", bytes.NewBufferString(`{}`)))
	req = req.WithContext(context.WithValue(req.Context(), authmw.ClaimsKey, &auth.Claims{UserID: "u2", Email: "u2@example.com"}))
	rr = httptest.NewRecorder()
	fresh.Setup(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
	}
	if mr.Exists(mfaSetupAttemptsKey("u2")) {
		t.Fatal("current_code_required must not increment the failure counter")
	}
}

// TestMFAHandlerVerify_BruteForceLockout mirrors the Disable lockout tests:
// N consecutive verification failures lock further /mfa/verify attempts (#87).
func TestMFAHandlerVerify_BruteForceLockout(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	h := NewHandler(&mockMFAService{verifyErr: errors.New("invalid_code")}, rdb, time.Minute)
	for i := 0; i < mfaMaxFailedAttempts; i++ {
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{"code":"000000"}`)))
		rr := httptest.NewRecorder()
		h.Verify(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("attempt %d: status=%d want=%d", i+1, rr.Code, http.StatusBadRequest)
		}
	}

	// The next attempt is locked out, even with a service that would succeed.
	h = NewHandler(&mockMFAService{}, rdb, time.Minute)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{"code":"123456"}`)))
	rr := httptest.NewRecorder()
	h.Verify(rr, req)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusTooManyRequests)
	}
}

// TestMFAHandlerVerify_SuccessClearsFailures ensures a successful verification
// resets the failure counter (#87).
func TestMFAHandlerVerify_SuccessClearsFailures(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()

	h := NewHandler(&mockMFAService{verifyErr: errors.New("invalid_code")}, rdb, time.Minute)
	for i := 0; i < mfaMaxFailedAttempts-1; i++ {
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{"code":"000000"}`)))
		rr := httptest.NewRecorder()
		h.Verify(rr, req)
	}

	h = NewHandler(&mockMFAService{}, rdb, time.Minute)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/verify", bytes.NewBufferString(`{"code":"123456"}`)))
	rr := httptest.NewRecorder()
	h.Verify(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusOK)
	}
	if mr.Exists(mfaVerifyAttemptsKey("u1")) {
		t.Fatal("successful verify must clear the failure counter")
	}
}

// TestMFAHandlerDisable_ReplayUnavailableFailsClosed ensures /mfa/disable
// returns 503 (not 400) when the replay-protection store is down (#102).
func TestMFAHandlerDisable_ReplayUnavailableFailsClosed(t *testing.T) {
	h := NewHandler(&mockMFAService{disableErr: ErrReplayUnavailable}, nil, 0)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/disable", bytes.NewBufferString(`{"code":"123456"}`)))
	rr := httptest.NewRecorder()
	h.Disable(rr, req)
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d want=%d", rr.Code, http.StatusServiceUnavailable)
	}
	var resp map[string]string
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil || resp["error"] != "mfa_unavailable" {
		t.Fatalf("unexpected body: %s", rr.Body.String())
	}
}

type mockNotifier struct {
	calls []struct{ alertType, to string }
	err   error
}
func (m *mockNotifier) SendSecurityAlert(_ context.Context, to, alertType, _, _, _ string) error {
	m.calls = append(m.calls, struct{ alertType, to string }{alertType, to})
	return m.err
}

func TestMFAHandlerVerify_SendsEmailOnSuccess(t *testing.T) {
	n := &mockNotifier{}
	h := NewHandler(&mockMFAService{}, nil, 0)
	h.ConfigureNotifier(n)

	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"code":"123456"}`)))
	rr := httptest.NewRecorder()
	h.Verify(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want=200", rr.Code)
	}
	if len(n.calls) != 1 || n.calls[0].alertType != "mfa_enabled" {
		t.Fatalf("expected mfa_enabled alert, got %+v", n.calls)
	}
	if n.calls[0].to != "u1@example.com" {
		t.Fatalf("expected alert to u1@example.com, got %s", n.calls[0].to)
	}
}

func TestMFAHandlerDisable_SendsEmailOnSuccess(t *testing.T) {
	n := &mockNotifier{}
	h := NewHandler(&mockMFAService{}, nil, 0)
	h.ConfigureNotifier(n)

	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"code":"123456"}`)))
	rr := httptest.NewRecorder()
	h.Disable(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want=200", rr.Code)
	}
	if len(n.calls) != 1 || n.calls[0].alertType != "mfa_disabled" {
		t.Fatalf("expected mfa_disabled alert, got %+v", n.calls)
	}
}

func TestMFAHandlerVerify_NoEmailWithoutNotifier(t *testing.T) {
	h := NewHandler(&mockMFAService{}, nil, 0)
	req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(`{"code":"123456"}`)))
	rr := httptest.NewRecorder()
	h.Verify(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want=200", rr.Code)
	}
}

func TestMFAHandlerStepUp_ExtendedPaths(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: "localhost:9999"})

	t.Run("bad json", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, rdb, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", bytes.NewBufferString("{bad")))
		rr := httptest.NewRecorder()
		h.StepUp(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("empty code", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, rdb, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", bytes.NewBufferString(`{"code":""}`)))
		rr := httptest.NewRecorder()
		h.StepUp(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("invalid code", func(t *testing.T) {
		h := NewHandler(&mockMFAService{validateOK: false}, rdb, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", bytes.NewBufferString(`{"code":"000000"}`)))
		rr := httptest.NewRecorder()
		h.StepUp(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
	})

	t.Run("token without a login ID", func(t *testing.T) {
		h := NewHandler(&mockMFAService{validateOK: true}, rdb, 0)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", bytes.NewBufferString(`{"code":"123456"}`))
		req = req.WithContext(context.WithValue(req.Context(), authmw.ClaimsKey, &auth.Claims{UserID: "u1"}))
		rr := httptest.NewRecorder()
		h.StepUp(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusUnauthorized)
		}
	})

	t.Run("redis error returns 500", func(t *testing.T) {
		h := NewHandler(&mockMFAService{validateOK: true}, rdb, time.Minute)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/step-up", bytes.NewBufferString(`{"code":"123456"}`)))
		rr := httptest.NewRecorder()
		h.StepUp(rr, req)
		if rr.Code != http.StatusInternalServerError {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusInternalServerError)
		}
	})
}

func TestMFAHandlerRegenerateRecoveryCodes(t *testing.T) {
	t.Run("unauthorized", func(t *testing.T) {
		h := NewHandler(&mockMFAService{}, nil, 0)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mfa/recovery-codes", nil)
		rr := httptest.NewRecorder()
		h.RegenerateRecoveryCodes(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusUnauthorized)
		}
	})

	t.Run("mfa disabled", func(t *testing.T) {
		h := NewHandler(&mockMFAService{regenerateErr: errors.New("mfa_disabled")}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/recovery-codes", nil))
		rr := httptest.NewRecorder()
		h.RegenerateRecoveryCodes(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusBadRequest)
		}
		var resp map[string]string
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil || resp["error"] != "mfa_disabled" {
			t.Fatalf("unexpected error response: %s", rr.Body.String())
		}
	})

	t.Run("success", func(t *testing.T) {
		codes := []string{"c1", "c2", "c3"}
		h := NewHandler(&mockMFAService{regenerateCodes: codes}, nil, 0)
		req := withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/recovery-codes", nil))
		rr := httptest.NewRecorder()
		h.RegenerateRecoveryCodes(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("status=%d want=%d", rr.Code, http.StatusOK)
		}
		var resp map[string][]string
		if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil || len(resp["recovery_codes"]) != 3 {
			t.Fatalf("unexpected response: %s", rr.Body.String())
		}
	})
}


// The session was signed out everywhere while the request ran.
func TestMFAHandler_SignedOutMeanwhile(t *testing.T) {
	h := NewHandler(&mockMFAService{setupErr: user.ErrSignedOut, verifyErr: user.ErrSignedOut}, nil, 0)
	for name, handler := range map[string]http.HandlerFunc{"setup": h.Setup, "verify": h.Verify} {
		rr := httptest.NewRecorder()
		handler(rr, withMFAClaims(httptest.NewRequest(http.MethodPost, "/api/v1/mfa/"+name, bytes.NewBufferString(`{"code":"123456"}`))))
		if rr.Code != http.StatusUnauthorized {
			t.Errorf("%s: status=%d want 401", name, rr.Code)
		}
	}
}
