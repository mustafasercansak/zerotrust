package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// These tests read the deployment files in infra/ and frontend/, so a mistake
// there (wrong upstream port, missing route, unsafe default) fails the unit
// suite instead of surfacing on the first production start.

const (
	infraNginxConf    = "../../../infra/nginx/nginx.conf"
	frontendNginxConf = "../../../frontend/nginx.conf"
	frontendImage     = "../../../frontend/Dockerfile"
	composeBase       = "../../../infra/docker-compose.yml"
	composeProd       = "../../../infra/docker-compose.prod.yml"
)

func readDeploymentFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.ReplaceAll(string(raw), "\r\n", "\n")
}

type nginxLocation struct {
	modifier string // "", "=", "~", "~*" or "^~"
	pattern  string
	upstream string // proxy_pass target, empty when served from disk
}

var (
	nginxLocationRE  = regexp.MustCompile(`(?m)^\s*location\s+(?:(=|~\*|~|\^~)\s+)?(\S+)\s*\{([^{}]*)\}`)
	nginxProxyPassRE = regexp.MustCompile(`proxy_pass\s+([^;\s]+)\s*;`)
	nginxListenRE    = regexp.MustCompile(`(?m)^\s*listen\s+(\d+)`)
	composeVarRE     = regexp.MustCompile(`\$\{(\w+)(?::[-?]([^}]*))?\}`)
)

func parseNginxLocations(conf string) []nginxLocation {
	var locations []nginxLocation
	for _, m := range nginxLocationRE.FindAllStringSubmatch(conf, -1) {
		loc := nginxLocation{modifier: m[1], pattern: m[2]}
		if p := nginxProxyPassRE.FindStringSubmatch(m[3]); p != nil {
			loc.upstream = p[1]
		}
		locations = append(locations, loc)
	}
	return locations
}

// nginxUpstream applies nginx's location precedence: exact match, then the
// longest prefix when marked ^~, then the first matching regex, then the
// longest prefix.
func nginxUpstream(t *testing.T, locations []nginxLocation, path string) string {
	t.Helper()
	var longest *nginxLocation
	for i, loc := range locations {
		switch loc.modifier {
		case "=":
			if loc.pattern == path {
				return loc.upstream
			}
		case "", "^~":
			if strings.HasPrefix(path, loc.pattern) && (longest == nil || len(loc.pattern) > len(longest.pattern)) {
				longest = &locations[i]
			}
		}
	}
	if longest == nil || longest.modifier != "^~" {
		for _, loc := range locations {
			if !strings.HasPrefix(loc.modifier, "~") {
				continue
			}
			expr := loc.pattern
			if loc.modifier == "~*" {
				expr = "(?i)" + expr
			}
			if regexp.MustCompile(expr).MatchString(path) {
				return loc.upstream
			}
		}
	}
	if longest == nil {
		t.Fatalf("no nginx location matches %s", path)
	}
	return longest.upstream
}

// TestNginxRoutesOIDCEndpointsToBackend covers every /oauth2/ route the server
// registers. The consent screen is a page of the SPA and must stay there.
func TestNginxRoutesOIDCEndpointsToBackend(t *testing.T) {
	const backend = "http://backend:8080"
	for _, file := range []string{infraNginxConf, frontendNginxConf} {
		locations := parseNginxLocations(readDeploymentFile(t, file))
		for _, path := range []string{
			"/oauth2/authorize",
			"/oauth2/token",
			"/oauth2/userinfo",
			"/oauth2/revoke",
			"/oauth2/introspect",
			"/oauth2/end_session",
			"/oauth2/clients/some-client",
			"/api/v1/oauth2/consent",
			"/.well-known/openid-configuration",
			"/.well-known/jwks.json",
		} {
			if got := nginxUpstream(t, locations, path); got != backend {
				t.Errorf("%s: %s goes to %q, want %q", file, path, got, backend)
			}
		}
		if got := nginxUpstream(t, locations, "/oauth2/consent"); got == backend {
			t.Errorf("%s: /oauth2/consent is a frontend page but goes to the backend", file)
		}
	}
}

func TestProductionNginxTargetsTheFrontendImagePort(t *testing.T) {
	listen := nginxListenRE.FindStringSubmatch(readDeploymentFile(t, frontendNginxConf))
	if listen == nil {
		t.Fatal("frontend/nginx.conf has no listen directive")
	}
	if !strings.Contains(readDeploymentFile(t, frontendImage), "EXPOSE "+listen[1]) {
		t.Errorf("frontend/Dockerfile does not expose port %s", listen[1])
	}

	got := nginxUpstream(t, parseNginxLocations(readDeploymentFile(t, infraNginxConf)), "/dashboard")
	got = strings.TrimSuffix(got, ":80")
	want := strings.TrimSuffix("http://frontend:"+listen[1], ":80")
	if got != want {
		t.Errorf("production nginx sends the UI to %q, the frontend image listens on port %s", got, listen[1])
	}
}

// composeBackendEnv returns the backend service's environment entries of one
// compose file. The files are plain block-style YAML, so indentation is enough.
func composeBackendEnv(t *testing.T, path string) map[string]string {
	t.Helper()
	env := map[string]string{}
	service, section := "", ""
	for _, line := range strings.Split(readDeploymentFile(t, path), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		switch indent := len(line) - len(strings.TrimLeft(line, " ")); {
		case indent == 2:
			service, section = strings.TrimSuffix(trimmed, ":"), ""
		case indent == 4:
			section = trimmed
		case indent == 6 && service == "backend" && section == "environment:":
			key, value, ok := strings.Cut(trimmed, ":")
			if !ok {
				t.Fatalf("%s: unexpected environment line %q", path, line)
			}
			value = strings.TrimSpace(value)
			if strings.HasPrefix(value, `"`) {
				value = value[1 : 1+strings.Index(value[1:], `"`)]
			}
			env[key] = value
		}
	}
	if len(env) == 0 {
		t.Fatalf("%s: no backend environment found", path)
	}
	return env
}

// TestProductionComposeBootsWithProductionGuards loads the server configuration
// from the merged compose files, the way "make up-prod" does.
func TestProductionComposeBootsWithProductionGuards(t *testing.T) {
	hostEnv := map[string]string{
		"DATABASE_URL":       "postgres://zerotrust:test-only@postgres:5432/zerotrust_db?sslmode=disable",
		"REDIS_PASSWORD":     "test-only",
		"SMTP_HOST":          "smtp.example.com",
		"PUBLIC_ORIGIN":      "https://auth.example.com",
		"MFA_ENABLED":        "true",
		"MFA_ENCRYPTION_KEY": strings.Repeat("a", 64),
	}
	applyCompose := func() {
		merged := composeBackendEnv(t, composeBase)
		for key, value := range composeBackendEnv(t, composeProd) {
			merged[key] = value
		}
		// The test binary runs with DEV_MODE=true and the developer's shell may
		// carry more; a variable the compose files do not set must be unset.
		for _, key := range []string{"DEV_MODE", "OIDC_ISSUER_URL"} {
			t.Setenv(key, "")
		}
		for key, value := range merged {
			t.Setenv(key, composeVarRE.ReplaceAllStringFunc(value, func(ref string) string {
				m := composeVarRE.FindStringSubmatch(ref)
				if v := hostEnv[m[1]]; v != "" {
					return v
				}
				return m[2]
			}))
		}
	}

	applyCompose()
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig with the production compose environment: %v", err)
	}
	if cfg.DevMode {
		t.Error("production compose leaves DEV_MODE on")
	}
	if cfg.OIDCIssuerURL != hostEnv["PUBLIC_ORIGIN"] {
		t.Errorf("OIDC issuer=%q, want the public origin %q", cfg.OIDCIssuerURL, hostEnv["PUBLIC_ORIGIN"])
	}

	if cfg.DPoPExpectedOrigin != hostEnv["PUBLIC_ORIGIN"] {
		t.Errorf("DPoP origin=%q, want the public origin %q", cfg.DPoPExpectedOrigin, hostEnv["PUBLIC_ORIGIN"])
	}

	// A DEV_MODE=true left in infra/.env must not reach production.
	hostEnv["DEV_MODE"] = "true"
	applyCompose()
	if cfg, err = loadConfig(); err != nil {
		t.Fatalf("loadConfig with DEV_MODE=true in infra/.env: %v", err)
	}
	if cfg.DevMode {
		t.Error("DEV_MODE from infra/.env turns development mode on in production")
	}
}

// TestLoadConfig_RequiresOIDCIssuerOutsideDevMode proves tokens cannot be
// issued under the localhost default in a real deployment.
func TestLoadConfig_RequiresOIDCIssuerOutsideDevMode(t *testing.T) {
	t.Setenv("DEV_MODE", "false")
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("DATABASE_URL", "postgres://user:pass@db.example.com:5432/zerotrust?sslmode=require")
	t.Setenv("REDIS_PASSWORD", "a-strong-redis-password")
	t.Setenv("OIDC_ISSUER_URL", "")
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "OIDC_ISSUER_URL") {
		t.Fatalf("loadConfig without OIDC_ISSUER_URL: err=%v, want an OIDC_ISSUER_URL error", err)
	}

	t.Setenv("DEV_MODE", "true")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatalf("loadConfig in DEV_MODE: %v", err)
	}
	if cfg.DPoPExpectedOrigin != "" {
		t.Errorf("development DPoP origin=%q want none", cfg.DPoPExpectedOrigin)
	}
	if cfg.OIDCIssuerURL != "http://localhost:8080" {
		t.Fatalf("development issuer=%q want http://localhost:8080", cfg.OIDCIssuerURL)
	}
}

// Without PUBLIC_ORIGIN compose must stop: a localhost issuer would be signed into
// every token of a real deployment.
func TestProductionComposeRequiresThePublicOrigin(t *testing.T) {
	required := 0
	for key, value := range composeBackendEnv(t, composeProd) {
		if !strings.Contains(value, "PUBLIC_ORIGIN") {
			continue
		}
		required++
		if !strings.HasPrefix(value, "${PUBLIC_ORIGIN:?") {
			t.Errorf("%s=%s has a default for PUBLIC_ORIGIN", key, value)
		}
	}
	if required == 0 {
		t.Error("PUBLIC_ORIGIN is not used")
	}
}
