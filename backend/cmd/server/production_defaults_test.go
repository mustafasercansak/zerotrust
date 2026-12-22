package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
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

// The backend runs as an unprivileged user and gets the key with the permissions it
// has on the host. They name the ID of that user, which must not change.
func TestDeployment_KeyAccessNamesTheServiceUser(t *testing.T) {
	image := readDeploymentFile(t, "../../Dockerfile")
	id := regexp.MustCompile(`adduser -S -u (\d+) -G app app`).FindStringSubmatch(image)
	if id == nil || !strings.Contains(image, "addgroup -S -g "+id[1]+" app") {
		t.Fatalf("backend/Dockerfile gives the service user no fixed ID: %v", id)
	}
	if !strings.Contains(readDeploymentFile(t, grantKeyAccess), "KEY_READER_ID:-"+id[1]+"}") {
		t.Errorf("%s does not name the ID %s", grantKeyAccess, id[1])
	}
	for _, path := range []string{"../../../scripts/generate-secrets.sh", "../../../infra/scripts/gen-jwt-key.sh"} {
		script := readDeploymentFile(t, path)
		if !strings.Contains(script, "grant-key-access.sh\"") || regexp.MustCompile(`chmod .*KEY_FILE`).MatchString(script) {
			t.Errorf("%s does not leave the permissions of the key to grant-key-access.sh", path)
		}
	}
}

const grantKeyAccess = "../../../infra/scripts/grant-key-access.sh"

// Runs the script and reads the resulting access control list.
func TestDeployment_KeyIsReadableForTheServiceUserOnly(t *testing.T) {
	for _, tool := range []string{"bash", "setfacl", "getfacl"} {
		if _, err := exec.LookPath(tool); err != nil || runtime.GOOS != "linux" {
			t.Skipf("needs %s on Linux", tool)
		}
	}
	dir := filepath.Join(t.TempDir(), "secrets")
	key := filepath.Join(dir, "jwt_primary.pem")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("key"), 0o644); err != nil {
		t.Fatal(err)
	}
	addOldReader(t, key)
	for round := 0; round < 2; round++ { // a second run must not change anything
		if out, err := exec.Command("bash", grantKeyAccess, key).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		acl, err := exec.Command("getfacl", "-cnp", key).Output()
		if err != nil {
			t.Fatal(err)
		}
		if want := "user::rw-\nuser:10001:r--\ngroup::---\nmask::r--\nother::---"; strings.TrimSpace(string(acl)) != want {
			t.Errorf("round %d: access control list\n%s\nwant\n%s", round, acl, want)
		}
	}
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("directory: %v err=%v want 0700", info.Mode(), err)
	}
}

// addOldReader leaves the kind of access control list that the script must not let
// come back to life: a further reader, and a file group without access.
func addOldReader(t *testing.T, key string) {
	t.Helper()
	if out, err := exec.Command("setfacl", "-m", "u:12345:r,g::---", key).CombinedOutput(); err != nil {
		t.Skipf("no access control lists here: %s", out)
	}
}

// Without setfacl the script uses the file group, but only on a file without an
// access control list: "chmod 640" would open its old entries again.
func TestDeployment_KeyAccessWithoutSetfacl(t *testing.T) {
	path := t.TempDir()
	for _, tool := range []string{"bash", "setfacl", "getfacl", "chgrp", "chmod", "dirname", "ls"} {
		found, err := exec.LookPath(tool)
		if err != nil || runtime.GOOS != "linux" {
			t.Skipf("needs %s on Linux", tool)
		}
		if tool != "setfacl" && tool != "getfacl" {
			if err := os.Symlink(found, filepath.Join(path, tool)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if out, err := exec.Command("ls", "--version").Output(); err != nil || !strings.Contains(string(out), "GNU coreutils") {
		t.Skip("needs the ls of GNU coreutils")
	}
	const (
		closed    = "user::rw-\ngroup::---\nother::---"
		plainLine = "echo '-rw------- 1 1000 1000 3 Dec 22 12:00 jwt_primary.pem'"
	)
	for name, tc := range map[string]struct {
		oldReader bool
		ls        string // replaces the listing of the file when set
		wantMode  os.FileMode
		wantACL   string
	}{
		"plain file":              {false, "", 0o640, "user::rw-\ngroup::r--\nother::---"},
		"plain file with SELinux": {false, "echo '-rw-------. 1 1000 1000 3 Dec 22 12:00 jwt_primary.pem'", 0o640, "user::rw-\ngroup::r--\nother::---"},
		"old access control list": {true, "", 0o600, "user::rw-\nuser:12345:r--\t#effective:---\ngroup::---\nmask::---\nother::---"},
		"listing fails":           {false, "exit 2", 0o600, closed},
		"listing fails halfway":   {false, plainLine + "; exit 1", 0o600, closed},
		"listing is empty":        {false, "exit 0", 0o600, closed},
		"listing is unclear":      {false, "echo '-rw-------? 1 1000 1000 3 Dec 22 12:00 jwt_primary.pem'", 0o600, closed},
	} {
		t.Run(name, func(t *testing.T) {
			path := path
			if tc.ls != "" {
				bash, _ := exec.LookPath("bash")
				fake := t.TempDir()
				script := "#!" + bash + "\nif [ \"$1\" = --version ]; then echo 'ls (GNU coreutils) 9.4'; exit; fi\n" + tc.ls + "\n"
				if err := os.WriteFile(filepath.Join(fake, "ls"), []byte(script), 0o755); err != nil {
					t.Fatal(err)
				}
				path = fake + ":" + path
			}
			key := filepath.Join(t.TempDir(), "jwt_primary.pem")
			if err := os.WriteFile(key, []byte("key"), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.oldReader {
				addOldReader(t, key)
			}
			// The own group stands for that of the backend: setting it needs no root.
			cmd := exec.Command("bash", grantKeyAccess, key)
			cmd.Env = []string{"PATH=" + path, "KEY_READER_GID=" + strconv.Itoa(os.Getgid())}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if warned := strings.Contains(string(out), "WARNING"); warned != (tc.wantMode == 0o600) {
				t.Errorf("output: %s", out)
			}
			if info, err := os.Stat(key); err != nil || info.Mode().Perm() != tc.wantMode {
				t.Errorf("mode=%v err=%v want %v", info.Mode(), err, tc.wantMode)
			}
			acl, err := exec.Command("getfacl", "-cnp", key).Output()
			if err != nil {
				t.Fatal(err)
			}
			if got := regexp.MustCompile(`\t+`).ReplaceAllString(strings.TrimSpace(string(acl)), "\t"); got != tc.wantACL {
				t.Errorf("access control list\n%s\nwant\n%s", got, tc.wantACL)
			}
		})
	}
}

// nginx starts last and has a fixed address, because the backend trusts exactly
// that one. Docker must not have given it to another container by then.
func TestDeployment_NginxAddressIsNotHandedOut(t *testing.T) {
	compose := readDeploymentFile(t, composeProd)
	address := regexp.MustCompile(`ipv4_address: (\S+)`).FindStringSubmatch(compose)
	dynamic := regexp.MustCompile(`ip_range: (\S+)`).FindStringSubmatch(compose)
	if address == nil || dynamic == nil {
		t.Fatalf("fixed address=%v range of the other containers=%v", address, dynamic)
	}
	if netip.MustParsePrefix(dynamic[1]).Contains(netip.MustParseAddr(address[1])) {
		t.Errorf("%s is in %s", address[1], dynamic[1])
	}
	if !strings.Contains(compose, `TRUSTED_PROXIES: "`+address[1]+`/32"`) {
		t.Error("the backend trusts another address than that of nginx")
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
