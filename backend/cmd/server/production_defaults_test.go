package main

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func setProductionEnv(t *testing.T) {
	t.Helper()
	for key, value := range map[string]string{
		"DEV_MODE":           "false",
		"DATABASE_URL":       "postgres://user:pass@db.example.com:5432/zerotrust?sslmode=require",
		"REDIS_PASSWORD":     "test-only",
		"SMTP_HOST":          "smtp.example.com",
		"OIDC_ISSUER_URL":    "https://auth.example.com",
		"MFA_ENABLED":        "true",
		"MFA_ENCRYPTION_KEY": strings.Repeat("a", 64),
	} {
		t.Setenv(key, value)
	}
}

// Administrators confirm every change with a second factor, so a production
// server without MFA could not be administered.
func TestLoadConfig_RequiresMFAOutsideDevMode(t *testing.T) {
	setProductionEnv(t)
	if _, err := loadConfig(); err != nil {
		t.Fatalf("complete production configuration: %v", err)
	}
	t.Setenv("MFA_ENABLED", "false")
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "MFA_ENABLED") {
		t.Errorf("MFA off in production: err=%v, want a refusal that names MFA_ENABLED", err)
	}
	t.Setenv("DEV_MODE", "true")
	if _, err := loadConfig(); err != nil {
		t.Errorf("MFA off in development: %v", err)
	}
}

func TestLoadConfig_PwnedPasswordCheck(t *testing.T) {
	setProductionEnv(t)
	for value, want := range map[string]bool{"": true, "true": true, "false": false} {
		t.Setenv("PWNED_PASSWORD_CHECK", value)
		if cfg, err := loadConfig(); err != nil || cfg.PwnedPasswordCheck != want {
			t.Errorf("%q: %v, %v; want %v", value, cfg.PwnedPasswordCheck, err, want)
		}
	}
	t.Setenv("PWNED_PASSWORD_CHECK", "maybe")
	if _, err := loadConfig(); err == nil {
		t.Error("an unreadable value was accepted")
	}
}

func TestMetricsHandler(t *testing.T) {
	for _, tc := range []struct {
		name, token, header string
		devMode             bool
		want                int
	}{
		{"production without a token", "", "", false, http.StatusNotFound},
		{"development without a token", "", "", true, http.StatusOK},
		{"no credentials", "scrape-me", "", false, http.StatusUnauthorized},
		{"wrong token", "scrape-me", "Bearer other", false, http.StatusUnauthorized},
		{"right token", "scrape-me", "Bearer scrape-me", false, http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		rr := httptest.NewRecorder()
		metricsHandler(tc.token, tc.devMode)(rr, req)
		if rr.Code != tc.want {
			t.Errorf("%s: status=%d, want %d", tc.name, rr.Code, tc.want)
		}
	}
}

// Every other request is cancelled after the timeout; event streams must not be.
func TestRequestTimeout_LeavesEventStreamsOpen(t *testing.T) {
	limited := map[string]bool{}
	h := requestTimeout(time.Minute)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, limited[r.URL.Path] = r.Context().Deadline()
	}))
	for _, path := range append([]string{"/api/v1/me"}, eventStreamPaths...) {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
		if want := path == "/api/v1/me"; limited[path] != want {
			t.Errorf("%s: has a time limit=%v, want %v", path, limited[path], want)
		}
	}
}

// Profile pictures are written to /app/uploads by the unprivileged user "app";
// without a volume they are lost with the container.
func TestDeployment_ProfilePicturesArePersistentAndWritable(t *testing.T) {
	image := readDeploymentFile(t, "../../Dockerfile")
	chown := strings.Index(image, "chown -R app:app uploads")
	if chown < 0 || chown > strings.Index(image, "USER app") {
		t.Error("backend/Dockerfile does not give the upload directory to the user app before switching to it")
	}
	if !strings.Contains(readDeploymentFile(t, composeBase), "- avatar_data:/app/uploads") {
		t.Error("docker-compose.yml has no volume for /app/uploads")
	}
}

// An image without a version changes under us with the next build.
func TestDeployment_BaseImagesArePinned(t *testing.T) {
	from := regexp.MustCompile(`(?m)^(?:FROM|\s+image:)\s+(\S+)`)
	version := regexp.MustCompile(`:\d`)
	for _, path := range []string{"../../Dockerfile", "../../Dockerfile.dev", frontendImage, composeBase, composeProd} {
		for _, m := range from.FindAllStringSubmatch(readDeploymentFile(t, path), -1) {
			if !version.MatchString(m[1]) {
				t.Errorf("%s: %s has no version", path, m[1])
			}
		}
	}
}
