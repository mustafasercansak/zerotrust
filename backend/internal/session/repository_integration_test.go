package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/internal/testdb"
	"github.com/zerotrust/backend/pkg/database"
	"github.com/zerotrust/backend/pkg/geoip"
)

func setupSessionIntegrationRepo(t *testing.T) (*Repository, string, *pgxpool.Pool, context.Context) {
	t.Helper()
	dbURL := testdb.URL(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("test db unavailable: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Skipf("test db unreachable: %v", err)
	}
	if err := database.RunMigrations(dbURL, "../../migrations"); err != nil {
		pool.Close()
		t.Fatalf("migrations failed: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE TABLE sessions, users CASCADE"); err != nil {
		pool.Close()
		t.Fatalf("cleanup failed: %v", err)
	}
	var userID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO users (email, email_hash, password_hash, locale)
		VALUES (
			'sess-repo@example.com',
			encode(digest('sess-repo@example.com', 'sha256'), 'hex'),
			'hash',
			'en'
		)
		RETURNING id::text
	`).Scan(&userID); err != nil {
		pool.Close()
		t.Fatalf("create user: %v", err)
	}
	return NewRepository(pool, NewEventHub()), userID, pool, ctx
}

// testLogin is the session of a login that began before any sign-out everywhere.
func testLogin(userID, tokenHash, ip, userAgent string, deviceInfo map[string]string, expiresAt time.Time) auth.NewSession {
	return auth.NewSession{
		UserID: userID, TokenHash: tokenHash, IP: ip, UserAgent: userAgent, DeviceInfo: deviceInfo, ExpiresAt: expiresAt,
		LoginID: uuid.NewString(), AuthenticatedAt: time.Now(),
	}
}

func hashTok(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(h[:])
}

type mockGeoIP struct{}

func (m *mockGeoIP) Lookup(ip string) (*geoip.Location, error) {
	if ip == "1.2.3.4" {
		return &geoip.Location{Country: "United States", CountryCode: "US", City: "Mountain View"}, nil
	}
	return nil, fmt.Errorf("unknown")
}

func TestSessionRepository_CreateAndListForUser(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	repo.SetGeoIP(&mockGeoIP{})

	expiry := time.Now().Add(time.Hour)
	h1, h2 := hashTok("tok-1"), hashTok("tok-2")

	current := testLogin(userID, h1, "1.2.3.4:1234", "Mozilla/5.0", nil, expiry)
	if err := repo.Create(ctx, current); err != nil {
		t.Fatalf("Create 1: %v", err)
	}
	if err := repo.Create(ctx, testLogin(userID, h2, "5.6.7.8:5678", "curl/8.0", nil, expiry)); err != nil {
		t.Fatalf("Create 2: %v", err)
	}

	sessions, err := repo.ListForUser(ctx, userID, current.LoginID)
	if err != nil {
		t.Fatalf("ListForUser: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("sessions=%d want=2", len(sessions))
	}
	if !sessions[0].IsCurrent || sessions[1].IsCurrent {
		t.Fatal("only the first result should be the current session")
	}

	// Verify geocoding
	var foundGeo bool
	for _, s := range sessions {
		if s.IPAddress == "1.2.3.4" {
			foundGeo = true
			if s.Location != "Mountain View, United States" {
				t.Errorf("got location %q, want %q", s.Location, "Mountain View, United States")
			}
			if s.CountryCode != "US" {
				t.Errorf("got country_code %q, want %q", s.CountryCode, "US")
			}
		}
	}
	if !foundGeo {
		t.Fatal("expected to find geocoded session with IP 1.2.3.4")
	}
}

func TestSessionRepository_FindUserIDByHash(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	h := hashTok("find-hash-token")
	if err := repo.Create(ctx, testLogin(userID, h, "127.0.0.1", "agent", nil, time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("Create: %v", err)
	}

	gotID, err := repo.FindUserIDByHash(ctx, h)
	if err != nil {
		t.Fatalf("FindUserIDByHash: %v", err)
	}
	if gotID != userID {
		t.Fatalf("userID=%q want=%q", gotID, userID)
	}

	_, err = repo.FindUserIDByHash(ctx, hashTok("nonexistent"))
	if err != ErrNotFound {
		t.Fatalf("missing hash: want ErrNotFound, got %v", err)
	}
}

func TestSessionRepository_RevokeByID(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	h := hashTok("revoke-by-id-token")
	if err := repo.Create(ctx, testLogin(userID, h, "127.0.0.1", "agent", nil, time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("Create: %v", err)
	}

	sessions, _ := repo.ListForUser(ctx, userID, "")
	if len(sessions) != 1 {
		t.Fatalf("expected 1 session, got %d", len(sessions))
	}
	id := sessions[0].ID

	if err := repo.RevokeByID(ctx, id, "00000000-0000-0000-0000-000000000000"); err != ErrNotFound {
		t.Fatalf("wrong user: want ErrNotFound, got %v", err)
	}
	if err := repo.RevokeByID(ctx, id, userID); err != nil {
		t.Fatalf("RevokeByID: %v", err)
	}
	if err := repo.RevokeByID(ctx, id, userID); err != ErrNotFound {
		t.Fatalf("duplicate revoke: want ErrNotFound, got %v", err)
	}
}

func TestSessionRepository_CreateReplacesTheSessionOfTheDevice(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	ip, ua, dev := "10.0.0.1", "TestAgent/1.0", map[string]string{"os": "linux"}
	login := func(token, ua string) string {
		t.Helper()
		s := testLogin(userID, hashTok(token), ip, ua, dev, time.Now().Add(time.Hour))
		s.MaxSessions = 5
		if err := repo.Create(ctx, s); err != nil {
			t.Fatalf("Create %s: %v", token, err)
		}
		return s.TokenHash
	}
	first, other, second := login("first", ua), login("other-device", "OtherAgent/1.0"), login("second", ua)
	for hash, want := range map[string]error{first: ErrNotFound, other: nil, second: nil} {
		if _, err := repo.FindUserIDByHash(ctx, hash); err != want {
			t.Errorf("session %s: err=%v want %v", hash[:6], err, want)
		}
	}
}

func TestSessionRepository_CreateEvictsExcessSessions(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	login := func(i, maxSessions int) error {
		s := testLogin(userID, hashTok(fmt.Sprintf("evict-%d", i)), "127.0.0.1", fmt.Sprintf("agent-%d", i), nil, time.Now().Add(time.Hour))
		s.MaxSessions = maxSessions
		return repo.Create(ctx, s)
	}
	for i := 0; i < 3; i++ {
		if err := login(i, 0); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}
	if sessions, _ := repo.ListForUser(ctx, userID, ""); len(sessions) != 3 {
		t.Fatalf("without a limit: %d sessions want 3", len(sessions))
	}
	if err := login(3, 2); err != nil {
		t.Fatalf("Create with a limit: %v", err)
	}
	sessions, _ := repo.ListForUser(ctx, userID, "")
	if len(sessions) != 2 {
		t.Fatalf("sessions=%d want 2", len(sessions))
	}
	for i, want := range []error{ErrNotFound, ErrNotFound, nil, nil} {
		if _, err := repo.FindUserIDByHash(ctx, hashTok(fmt.Sprintf("evict-%d", i))); err != want {
			t.Errorf("session %d: err=%v want %v", i, err, want)
		}
	}
}

func TestSessionRepository_DeleteExpiredAndRevokeStale(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	if err := repo.Create(ctx, testLogin(userID, hashTok("active-tok"), "127.0.0.1", "agent", nil, time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("Create active: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO sessions (user_id, refresh_token_hash, expires_at)
		VALUES ($1, $2, now() - interval '1 hour')
	`, userID, hashTok("expired-tok")); err != nil {
		t.Fatalf("insert expired: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO sessions (user_id, refresh_token_hash, expires_at, created_at)
		VALUES ($1, $2, now() + interval '1 hour', now() - interval '5 minutes')
	`, userID, hashTok("stale-tok")); err != nil {
		t.Fatalf("insert stale: %v", err)
	}

	n, err := repo.RevokeStaleInitialSessions(ctx)
	if err != nil {
		t.Fatalf("RevokeStaleInitialSessions: %v", err)
	}
	if n != 1 {
		t.Fatalf("stale revoked=%d want=1", n)
	}

	deleted, err := repo.DeleteExpired(ctx)
	if err != nil {
		t.Fatalf("DeleteExpired: %v", err)
	}
	if deleted < 2 {
		t.Fatalf("deleted=%d want>=2", deleted)
	}

	sessions, _ := repo.ListForUser(ctx, userID, "")
	if len(sessions) != 1 {
		t.Fatalf("expected 1 active session, got %d", len(sessions))
	}
}

func TestSessionRepository_GetActiveSessions(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	for i := 0; i < 2; i++ {
		if err := repo.Create(ctx, testLogin(userID, hashTok(fmt.Sprintf("get-active-%d", i)), "127.0.0.1", "agent", nil, time.Now().Add(time.Hour))); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}

	active, err := repo.GetActiveSessions(ctx, userID)
	if err != nil {
		t.Fatalf("GetActiveSessions: %v", err)
	}
	if len(active) != 2 {
		t.Fatalf("active=%d want=2", len(active))
	}
}

// fakeOIDCRevoker records RevokeAllForUser calls; stands in for the OIDC
// refresh-token store wired via SetOIDCRefreshRevoker (#82).
type fakeOIDCRevoker struct {
	called []string
}

func (f *fakeOIDCRevoker) RevokeAllForUser(_ context.Context, userID string) error {
	f.called = append(f.called, userID)
	return nil
}

// TestRevokeAllForUser_InvokesOIDCRevoker verifies that every
// RevokeAllForUser call (password change, admin revoke-all, reuse response)
// also reaches the registered OIDC refresh-token revoker (#82).
func TestRevokeAllForUser_InvokesOIDCRevoker(t *testing.T) {
	repo, userID, pool, ctx := setupSessionIntegrationRepo(t)
	defer pool.Close()

	fake := &fakeOIDCRevoker{}
	repo.SetOIDCRefreshRevoker(fake)

	if err := repo.Create(ctx, testLogin(userID, hashTok("oidc-hook-tok"), "127.0.0.1", "agent", nil, time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := repo.RevokeAllForUser(ctx, userID); err != nil {
		t.Fatalf("RevokeAllForUser: %v", err)
	}
	if len(fake.called) != 1 || fake.called[0] != userID {
		t.Errorf("OIDC revoker calls = %v, want exactly [%s]", fake.called, userID)
	}
	var revoked, signedOut bool
	if err := pool.QueryRow(ctx, `
		SELECT s.is_revoked, u.auth_generation > s.auth_generation
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.refresh_token_hash = $1
	`, hashTok("oidc-hook-tok")).Scan(&revoked, &signedOut); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !revoked || !signedOut {
		t.Errorf("revoked=%v signedOut=%v want both", revoked, signedOut)
	}
}
