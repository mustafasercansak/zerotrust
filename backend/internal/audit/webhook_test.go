package audit

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockSettingsReader struct {
	enabled bool
	url     string
}

func (m *mockSettingsReader) GetBool(_ context.Context, key string, defaultVal bool) bool {
	if key == "webhook_enabled" {
		return m.enabled
	}
	return defaultVal
}

func (m *mockSettingsReader) GetString(_ context.Context, key string, defaultVal string) string {
	if key == "webhook_url" {
		return m.url
	}
	return defaultVal
}

func TestIsHighRiskEvent(t *testing.T) {
	tests := []struct {
		name   string
		entry  Entry
		expect bool
	}{
		{
			name:   "login failure",
			entry:  Entry{Action: "request.auth.login", Metadata: map[string]any{"outcome": "failure"}},
			expect: true,
		},
		{
			name:   "login success",
			entry:  Entry{Action: "request.auth.login", Metadata: map[string]any{"outcome": "success"}},
			expect: false,
		},
		{
			name:   "mfa verify failure",
			entry:  Entry{Action: "mfa.verify", Metadata: map[string]any{"outcome": "failure"}},
			expect: true,
		},
		{
			name:   "user status update success",
			entry:  Entry{Action: "admin.user.status_update", Metadata: map[string]any{"outcome": "success"}},
			expect: true,
		},
		{
			name:   "user status update failure",
			entry:  Entry{Action: "admin.user.status_update", Metadata: map[string]any{"outcome": "failure"}},
			expect: true,
		},
		{
			name:   "roles update",
			entry:  Entry{Action: "admin.user.roles_update"},
			expect: true,
		},
		{
			name:   "session revoke",
			entry:  Entry{Action: "session.revoke"},
			expect: true,
		},
		{
			name:   "oidc client created",
			entry:  Entry{Action: "oidc.client_created"},
			expect: true,
		},
		{
			name:   "oidc client updated",
			entry:  Entry{Action: "oidc.client_updated"},
			expect: true,
		},
		{
			name:   "oidc client deleted",
			entry:  Entry{Action: "oidc.client_deleted"},
			expect: true,
		},
		{
			name:   "random low-risk action",
			entry:  Entry{Action: "user.profile_view", Metadata: map[string]any{"outcome": "success"}},
			expect: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := isHighRiskEvent(tc.entry)
			if got != tc.expect {
				t.Fatalf("isHighRiskEvent()=%v want=%v", got, tc.expect)
			}
		})
	}
}

func TestSendWebhook(t *testing.T) {
	var receivedPayload SlackPayload
	var mu sync.Mutex
	called := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		called = true

		if r.Method != http.MethodPost {
			t.Errorf("expected POST request, got %s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("expected Content-Type application/json, got %s", ct)
		}

		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("failed to read request body: %v", err)
			return
		}

		if err := json.Unmarshal(bodyBytes, &receivedPayload); err != nil {
			t.Errorf("failed to unmarshal request body to SlackPayload: %v", err)
		}

		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	repo := NewRepository(nil)
	repo.SetWebhookClient(http.DefaultClient)
	ctx := context.Background()
	userID := "user-123"
	entry := Entry{
		UserID:    &userID,
		Action:    "admin.user.status_update",
		Resource:  "/api/v1/admin/users/user-123/status",
		IPAddress: "192.168.1.1",
		Metadata:  map[string]any{"outcome": "success"},
	}

	err := repo.sendWebhook(ctx, server.URL, entry)
	if err != nil {
		t.Fatalf("sendWebhook failed: %v", err)
	}

	mu.Lock()
	if !called {
		t.Fatal("webhook was not called")
	}
	mu.Unlock()

	if !strings.Contains(receivedPayload.Text, "High-Risk Security Alert") {
		t.Errorf("unexpected payload text: %s", receivedPayload.Text)
	}

	if len(receivedPayload.Attachments) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(receivedPayload.Attachments))
	}

	att := receivedPayload.Attachments[0]
	if att.Color != "#f0ad4e" { // warning color
		t.Errorf("expected attachment color #f0ad4e, got %s", att.Color)
	}

	var foundAction, foundOutcome, foundUser, foundIP bool
	for _, field := range att.Fields {
		switch field.Title {
		case "Action":
			foundAction = true
			if field.Value != "admin.user.status_update" {
				t.Errorf("unexpected Action field value: %s", field.Value)
			}
		case "Outcome":
			foundOutcome = true
			if field.Value != "success" {
				t.Errorf("unexpected Outcome field value: %s", field.Value)
			}
		case "User ID":
			foundUser = true
			if field.Value != "user-123" {
				t.Errorf("unexpected User ID field value: %s", field.Value)
			}
		case "IP Address":
			foundIP = true
			if field.Value != "192.168.1.1" {
				t.Errorf("unexpected IP Address field value: %s", field.Value)
			}
		}
	}

	if !foundAction || !foundOutcome || !foundUser || !foundIP {
		t.Errorf("missing expected fields in slack attachment: %+v", att.Fields)
	}
}

func TestTestWebhook(t *testing.T) {
	var receivedAction string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload SlackPayload
		if err := json.NewDecoder(r.Body).Decode(&payload); err == nil {
			for _, f := range payload.Attachments[0].Fields {
				if f.Title == "Action" {
					receivedAction = f.Value
				}
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	repo := NewRepository(nil)
	repo.SetWebhookClient(http.DefaultClient)
	if err := repo.TestWebhook(context.Background(), server.URL); err != nil {
		t.Fatalf("TestWebhook returned error: %v", err)
	}
	if receivedAction != "system.webhook_test" {
		t.Errorf("expected action system.webhook_test, got %q", receivedAction)
	}
}

func TestTestWebhook_DeliveryFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	repo := NewRepository(nil)
	repo.SetWebhookClient(http.DefaultClient)
	if err := repo.TestWebhook(context.Background(), server.URL); err == nil {
		t.Fatal("expected error on non-2xx response, got nil")
	}
}

func TestValidateWebhookURL(t *testing.T) {
	cases := []struct {
		name          string
		url           string
		allowInsecure bool
		wantErr       bool
	}{
		{"loopback rejected", "http://127.0.0.1/hook", true, true},
		{"localhost rejected", "http://localhost/hook", true, true},
		{"private 10.x rejected", "http://10.0.0.1/hook", true, true},
		{"private 192.168.x rejected", "http://192.168.1.1/hook", true, true},
		{"private 172.16.x rejected", "http://172.16.0.1/hook", true, true},
		{"link-local rejected", "http://169.254.169.254/hook", true, true},
		{"file scheme rejected", "file:///etc/passwd", false, true},
		{"ftp scheme rejected", "ftp://example.com/hook", false, true},
		{"empty URL rejected", "", false, true},
		{"no hostname rejected", "http:///hook", true, true},
		{"http rejected by default", "http://1.1.1.1/hook", false, true},
		{"http allowed with allow-insecure", "http://1.1.1.1/hook", true, false},
		{"https allowed", "https://1.1.1.1/hook", false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateWebhookURL(tc.url, tc.allowInsecure)
			if (err != nil) != tc.wantErr {
				t.Errorf("validateWebhookURL(%q, %v) error=%v wantErr=%v", tc.url, tc.allowInsecure, err, tc.wantErr)
			}
		})
	}
}

func TestRepository_LogTriggersWebhookAsynchronously(t *testing.T) {
	pool, ctx, repo, _ := setupTestDB(t)
	defer pool.Close()

	var mu sync.Mutex
	called := false

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		called = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	reader := &mockSettingsReader{enabled: true, url: server.URL}
	repo.SetSettingsReader(reader)
	repo.SetWebhookClient(http.DefaultClient)

	entry := Entry{
		Action:    "admin.user.status_update",
		IPAddress: "127.0.0.1",
		Metadata:  map[string]any{"outcome": "success"},
	}

	if err := repo.Log(ctx, entry); err != nil {
		t.Fatalf("Log failed: %v", err)
	}

	// Since webhook is dispatched in a background goroutine, wait a short moment
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if !called {
		t.Fatal("expected webhook to be triggered asynchronously")
	}
}

// TestRepository_LogThrottlesRepeatedWebhooksBySameIP proves a flood of
// identical high-risk events from the same IP fires the webhook once per
// throttle window rather than once per event, protecting the outbound
// webhook channel from exhaustion. (ISSUE_LIST #94)
func TestRepository_LogThrottlesRepeatedWebhooksBySameIP(t *testing.T) {
	pool, ctx, repo, _ := setupTestDB(t)
	defer pool.Close()

	var mu sync.Mutex
	callCount := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		callCount++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	reader := &mockSettingsReader{enabled: true, url: server.URL}
	repo.SetSettingsReader(reader)
	repo.SetWebhookClient(http.DefaultClient)

	for i := 0; i < 5; i++ {
		entry := Entry{
			Action:    "auth.refresh_failed",
			IPAddress: "203.0.113.5",
			Metadata:  map[string]any{"outcome": "failure"},
		}
		if err := repo.Log(ctx, entry); err != nil {
			t.Fatalf("Log failed: %v", err)
		}
	}

	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if callCount != 1 {
		t.Fatalf("expected exactly 1 webhook dispatch for 5 repeated events, got %d", callCount)
	}
}

// TestRepository_LogDoesNotThrottleDifferentIPs proves the throttle key is
// scoped per source IP, so one attacker cannot suppress alerts for everyone.
func TestRepository_LogDoesNotThrottleDifferentIPs(t *testing.T) {
	pool, ctx, repo, _ := setupTestDB(t)
	defer pool.Close()

	var mu sync.Mutex
	callCount := 0

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		callCount++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	reader := &mockSettingsReader{enabled: true, url: server.URL}
	repo.SetSettingsReader(reader)
	repo.SetWebhookClient(http.DefaultClient)

	ips := []string{"203.0.113.1", "203.0.113.2"}
	for _, ip := range ips {
		entry := Entry{
			Action:    "auth.refresh_failed",
			IPAddress: ip,
			Metadata:  map[string]any{"outcome": "failure"},
		}
		if err := repo.Log(ctx, entry); err != nil {
			t.Fatalf("Log failed: %v", err)
		}
	}

	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if callCount != 2 {
		t.Fatalf("expected 2 webhook dispatches for 2 distinct IPs, got %d", callCount)
	}
}

func TestWebhook_ConfiguredInternalNetworkIsBlocked(t *testing.T) {
	const target = "https://198.51.100.11/hook"
	if err := validateWebhookURL(target, false); err != nil {
		t.Fatalf("without configuration: %v", err)
	}
	_, network, _ := net.ParseCIDR("198.51.100.0/24")
	if err := validateWebhookURL(target, false, network); err == nil {
		t.Fatal("the configured internal network is reachable")
	}
	conn, err := ssrfSafeTransport([]*net.IPNet{network}).DialContext(context.Background(), "tcp", "198.51.100.11:443")
	if err == nil {
		conn.Close()
		t.Fatal("the transport connected to the internal network")
	}
	if !isBlockedWebhookAddress("fe80::1%eth0", nil) {
		t.Fatal("an address with an IPv6 zone is not blocked")
	}
}

func TestWebhook_DoesNotFollowRedirects(t *testing.T) {
	followed := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			followed = true
			return
		}
		http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	client := newWebhookClient(nil)
	client.Transport = http.DefaultTransport // the real one refuses the local test server
	repo := NewRepository(nil)
	repo.SetWebhookClient(client)
	if err := repo.TestWebhook(context.Background(), server.URL); err == nil || followed {
		t.Fatalf("err=%v followed=%v want an error and no second request", err, followed)
	}
}
