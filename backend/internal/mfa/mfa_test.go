package mfa

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerotrust/backend/internal/testdb"
	"github.com/zerotrust/backend/internal/user"
	"github.com/zerotrust/backend/pkg/database"
)

func mockHandlerDeps(t *testing.T) (*Handler, *Service, *Repository, *user.Repository, *pgxpool.Pool, context.Context) {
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
	repo := NewRepository(pool)
	userRepo := user.NewRepository(pool)
	key := []byte("thisis32byteslongsecretkey123456")
	svc := NewService(repo, key, nil)

	if _, err := pool.Exec(ctx, "DELETE FROM user_mfa"); err != nil {
		pool.Close()
		t.Fatalf("cleanup user_mfa failed: %v", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM users"); err != nil {
		pool.Close()
		t.Fatalf("cleanup users failed: %v", err)
	}

	h := NewHandler(svc, nil, 0)
	return h, svc, repo, userRepo, pool, ctx
}

func TestMFAIntegration(t *testing.T) {
	h, svc, repo, userRepo, pool, ctx := mockHandlerDeps(t)
	if h == nil {
		t.Skip("TEST_DATABASE_URL not set")
	}
	defer pool.Close()

	u, err := userRepo.Create(ctx, "mfa@example.com", "hash", "en")
	if err != nil {
		t.Fatalf("User create failed: %v", err)
	}

	// 1. Setup MFA
	qr, secret, codes, err := svc.Setup(ctx, u.ID, 0, "mfa@example.com", "")
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	if qr == "" || secret == "" || len(codes) != 10 && len(codes) != 8 {
		t.Fatal("Invalid setup response")
	}

	// 2. Validate pending secret
	if enabled, err := svc.IsEnabled(ctx, u.ID); err != nil || enabled {
		t.Fatalf("IsEnabled=(%v, %v), should not be enabled", enabled, err)
	}

	// Try verifying with invalid code
	err = svc.VerifyAndEnable(ctx, u.ID, 0, "000000", "")
	if err == nil {
		t.Fatal("Expected error with invalid code")
	}

	// Directly insert pending to simulate state for other tests if needed
	repo.UpsertPending(ctx, u.ID, 0, "enc", []string{"code1"})

	// Get recovery codes
	rc, _ := repo.RecoveryCodes(ctx, u.ID)
	if len(rc) != 0 {
		t.Fatal("Should have no active recovery codes yet")
	}

	// Disable
	if err := repo.Enable(ctx, u.ID, 0, "replaced"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("enabling a replaced candidate: err=%v want ErrNotFound", err)
	}
	if err := repo.Enable(ctx, u.ID, 0, "enc"); err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	if enabled, err := repo.IsEnabled(ctx, u.ID); err != nil || !enabled {
		t.Fatalf("IsEnabled=(%v, %v), should be enabled", enabled, err)
	}

	err = svc.Disable(ctx, u.ID, "000000")
	if err == nil {
		t.Fatal("Disable should fail with bad code")
	}

	repo.Delete(ctx, u.ID)
}

type mockRepo struct{ store }

func (m mockRepo) IsEnabled(ctx context.Context, userID string) (bool, error) { return false, nil }

// TestRecoveryCodeConcurrentUse verifies that concurrent validation of the
// same recovery code succeeds exactly once: consumption is atomic under a
// per-user row lock (#95).
func TestRecoveryCodeConcurrentUse(t *testing.T) {
	h, svc, repo, userRepo, pool, ctx := mockHandlerDeps(t)
	if h == nil {
		t.Skip("TEST_DATABASE_URL not set")
	}
	defer pool.Close()

	u, err := userRepo.Create(ctx, "mfa-race@example.com", "hash", "en")
	if err != nil {
		t.Fatalf("User create failed: %v", err)
	}

	_, _, rawCodes, err := svc.Setup(ctx, u.ID, 0, "mfa-race@example.com", "")
	if err != nil {
		t.Fatalf("Setup failed: %v", err)
	}
	pendingEnc, err := repo.PendingSecretEnc(ctx, u.ID)
	if err != nil {
		t.Fatalf("PendingSecretEnc failed: %v", err)
	}
	if err := repo.Enable(ctx, u.ID, 0, pendingEnc); err != nil {
		t.Fatalf("Enable failed: %v", err)
	}

	const attempts = 16
	var wg sync.WaitGroup
	var successes int64
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if svc.Validate(ctx, u.ID, rawCodes[0]) {
				atomic.AddInt64(&successes, 1)
			}
		}()
	}
	wg.Wait()

	if successes != 1 {
		t.Fatalf("concurrent use of the same recovery code succeeded %d times, want exactly 1", successes)
	}
}

func TestMFAInvalidKey(t *testing.T) {
	_, _, _, err := NewService(mockRepo{}, []byte("short"), nil).Setup(context.Background(), "id", 0, "email", "")
	if err == nil {
		t.Fatal("Expected error with short key")
	}
}

// Regression: the admin handler receives a typed-nil *Repository when MFA is
// disabled; method calls on it must not panic (found via E2E: GET
// /api/v1/admin/users returned 500 with MFA_ENABLED=false).
func TestNilRepositoryMethodsAreSafe(t *testing.T) {
	var r *Repository

	enabled, err := r.IsEnabledForUser(context.Background(), "u1")
	if err != nil || enabled {
		t.Fatalf("IsEnabledForUser on nil repo = (%v, %v), want (false, nil)", enabled, err)
	}

	set, err := r.EnabledForUsers(context.Background(), []string{"u1", "u2"})
	if err != nil || len(set) != 0 {
		t.Fatalf("EnabledForUsers on nil repo = (%v, %v), want (empty, nil)", set, err)
	}
}
