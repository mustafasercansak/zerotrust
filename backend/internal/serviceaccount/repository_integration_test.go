package serviceaccount

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerotrust/backend/internal/testdb"
	"github.com/zerotrust/backend/pkg/database"
)

func setupSARepo(t *testing.T) (*Repository, *pgxpool.Pool, context.Context) {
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
	if _, err := pool.Exec(ctx, "TRUNCATE TABLE service_account_scopes, service_accounts, users CASCADE"); err != nil {
		pool.Close()
		t.Fatalf("cleanup failed: %v", err)
	}
	return NewRepository(pool), pool, ctx
}

func TestSARepository_CreateAndFind(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	sa, secret, err := repo.Create(ctx, "test-sa", "", []string{"tokens:validate", "users:read"}, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if sa.ClientID == "" || !sa.IsActive {
		t.Fatalf("unexpected service account: %+v", sa)
	}
	if len(sa.Scopes) != 2 {
		t.Fatalf("scopes=%d want=2", len(sa.Scopes))
	}
	if secret == "" {
		t.Fatal("expected non-empty secret")
	}

	found, err := repo.FindByClientID(ctx, sa.ClientID)
	if err != nil {
		t.Fatalf("FindByClientID: %v", err)
	}
	if found.ID != sa.ID {
		t.Fatalf("id mismatch: got=%q want=%q", found.ID, sa.ID)
	}

	_, err = repo.FindByClientID(ctx, "nonexistent")
	if err != ErrNotFound {
		t.Fatalf("missing clientID: want ErrNotFound, got %v", err)
	}
}

func TestSARepository_CreateDuplicateName(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	if _, _, err := repo.Create(ctx, "dup-sa", "", nil, nil, false); err != nil {
		t.Fatalf("first Create: %v", err)
	}
	_, _, err := repo.Create(ctx, "dup-sa", "", nil, nil, false)
	if err != ErrNameTaken {
		t.Fatalf("duplicate name: want ErrNameTaken, got %v", err)
	}
}

func TestSARepository_List(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	for i := 0; i < 3; i++ {
		name := "list-sa-" + string(rune('a'+i))
		if _, _, err := repo.Create(ctx, name, "", nil, nil, false); err != nil {
			t.Fatalf("Create %d: %v", i, err)
		}
	}

	result, err := repo.List(ctx, ListParams{Limit: 25})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(result.Accounts) != 3 {
		t.Fatalf("accounts=%d want=3", len(result.Accounts))
	}
}

func TestSARepository_Update(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	sa, _, err := repo.Create(ctx, "update-sa", "", []string{"users:read"}, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	before, updated, err := repo.Update(ctx, sa.ID, "updated-sa", []string{"tokens:validate"}, nil, true, nil)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if before.Name != "update-sa" || !reflect.DeepEqual(before.Scopes, []string{"users:read"}) {
		t.Errorf("before=%+v want the replaced account", before)
	}
	if updated.Name != "updated-sa" {
		t.Fatalf("name=%q want=updated-sa", updated.Name)
	}
	if len(updated.Scopes) != 1 || updated.Scopes[0] != "tokens:validate" {
		t.Fatalf("scopes=%v want=[tokens:validate]", updated.Scopes)
	}

	_, _, err = repo.Update(ctx, "00000000-0000-0000-0000-000000000000", "x", nil, nil, true, nil)
	if err != ErrNotFound {
		t.Fatalf("missing id: want ErrNotFound, got %v", err)
	}
}

// The audit log chains the changes: what one replaced is what another one stored.
func TestSARepository_ConcurrentUpdatesReportWhatTheyReplaced(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()
	sa, _, err := repo.Create(ctx, "name-0", "", nil, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Both changes start while the row is held, so that they really overlap.
	hold, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx) //nolint:errcheck
	if _, err := hold.Exec(ctx, `SELECT 1 FROM service_accounts WHERE id = $1 FOR UPDATE`, sa.ID); err != nil {
		t.Fatal(err)
	}
	const changes = 2
	replaced := make(chan string, changes)
	var wg sync.WaitGroup
	for i := 1; i <= changes; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			before, _, err := repo.Update(ctx, sa.ID, fmt.Sprintf("name-%d", i), nil, nil, true, nil)
			if err != nil {
				t.Errorf("Update %d: %v", i, err)
				return
			}
			replaced <- before.Name
		}()
	}
	testdb.WaitForLocks(t, pool, changes)
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(replaced)
	seen := map[string]bool{}
	for name := range replaced {
		if seen[name] {
			t.Errorf("two changes claim to have replaced %q", name)
		}
		seen[name] = true
	}
}

func TestSARepository_SetActive(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	sa, _, err := repo.Create(ctx, "active-sa", "", nil, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if before, err := repo.SetActive(ctx, sa.ID, false); err != nil || !before {
		t.Fatalf("SetActive false: %v", err)
	}
	found, _ := repo.FindByClientID(ctx, sa.ClientID)
	if found.IsActive {
		t.Fatal("expected is_active=false after deactivation")
	}

	if before, err := repo.SetActive(ctx, sa.ID, true); err != nil || before {
		t.Fatalf("SetActive true: %v", err)
	}

	if _, err := repo.SetActive(ctx, "00000000-0000-0000-0000-000000000000", false); err != ErrNotFound {
		t.Fatalf("missing id: want ErrNotFound, got %v", err)
	}
}

func TestSARepository_Revoke(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	sa, _, err := repo.Create(ctx, "revoke-sa", "", nil, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if deleted, err := repo.Revoke(ctx, sa.ID); err != nil || deleted.Name != "revoke-sa" {
		t.Fatalf("Revoke: %v", err)
	}

	if _, err := repo.Revoke(ctx, "00000000-0000-0000-0000-000000000000"); err != ErrNotFound {
		t.Fatalf("missing id: want ErrNotFound, got %v", err)
	}
}

func TestSARepository_CheckSecret(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	sa, secret, err := repo.Create(ctx, "secret-sa", "", nil, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if !repo.CheckSecret(sa.ClientSecretHash, secret) {
		t.Fatal("CheckSecret should return true for correct secret")
	}
	if repo.CheckSecret(sa.ClientSecretHash, "wrong-secret") {
		t.Fatal("CheckSecret should return false for wrong secret")
	}
}

func TestSARepository_AllPermissions(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	perms, err := repo.allPermissions(ctx)
	if err != nil {
		t.Fatalf("allPermissions: %v", err)
	}
	if len(perms) == 0 {
		t.Fatal("expected at least some permissions seeded")
	}
	if !perms["users:read"] {
		t.Fatal("expected users:read permission to exist")
	}
}

func TestSARepository_RotateSecret(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	sa, originalSecret, err := repo.Create(ctx, "rotate-sa", "", nil, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	updated, newSecret, err := repo.RotateSecret(ctx, sa.ID, false, anyScopes)
	if err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if newSecret == "" || newSecret == originalSecret {
		t.Fatal("expected new distinct secret after rotation")
	}
	if updated.OldClientSecretHash == nil {
		t.Fatal("expected old secret hash to be stored")
	}
	if updated.OldSecretExpiresAt == nil {
		t.Fatal("expected old secret expiry to be set")
	}

	if !repo.CheckSecret(updated.ClientSecretHash, newSecret) {
		t.Fatal("new secret should verify against new hash")
	}
	if !repo.CheckSecret(*updated.OldClientSecretHash, originalSecret) {
		t.Fatal("old secret should still verify during grace period")
	}
}

func TestSARepository_CreateWithExpiry(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()

	exp := time.Now().Add(24 * time.Hour)
	sa, _, err := repo.Create(ctx, "expiry-sa", "", nil, &exp, false)
	if err != nil {
		t.Fatalf("Create with expiry: %v", err)
	}
	if sa.ExpiresAt == nil {
		t.Fatal("expected ExpiresAt to be set")
	}
}

func TestSARepository_RotateSecretRevokesTheOldOne(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()
	sa, _, err := repo.Create(ctx, "rotate-revoke-sa", "", nil, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	updated, _, err := repo.RotateSecret(ctx, sa.ID, true, anyScopes)
	if err != nil {
		t.Fatalf("RotateSecret: %v", err)
	}
	if updated.OldClientSecretHash != nil || updated.OldSecretExpiresAt != nil {
		t.Errorf("the old secret is still stored: %+v", updated)
	}
}

func TestSARepository_DPoPRequired(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()
	sa, _, err := repo.Create(ctx, "dpop-sa", "", nil, nil, true)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !sa.DPoPRequired {
		t.Error("Create lost dpop_required")
	}
	// nil keeps the value, false switches it off.
	_, updated, err := repo.Update(ctx, sa.ID, "dpop-sa", nil, nil, true, nil)
	if err != nil || !updated.DPoPRequired {
		t.Errorf("Update without a value: %+v, %v", updated, err)
	}
	off := false
	if _, _, err := repo.Update(ctx, sa.ID, "dpop-sa", nil, nil, true, &off); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got, err := repo.FindByClientID(ctx, sa.ClientID)
	if err != nil || got.DPoPRequired || got.Name != "dpop-sa" {
		t.Errorf("FindByClientID: %+v, %v", got, err)
	}
}

func anyScopes([]string) error { return nil }

// The scopes are widened while somebody rotates the secret: the check must see
// the new scopes, or the reader of the secret gets permissions they do not hold.
func TestSARepository_RotateSecretWaitsForAScopeChange(t *testing.T) {
	repo, pool, ctx := setupSARepo(t)
	defer pool.Close()
	sa, secret, err := repo.Create(ctx, "rotate-race-sa", "", nil, nil, false)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// What Update does, held open before the commit.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE service_accounts SET name = name WHERE id = $1`, sa.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO service_account_scopes (service_account_id, scope) VALUES ($1, 'users:delete')`, sa.ID); err != nil {
		t.Fatal(err)
	}

	refused := errors.New("refused")
	done := make(chan error, 1)
	go func() {
		_, _, err := repo.RotateSecret(ctx, sa.ID, true, func(scopes []string) error {
			if len(scopes) > 0 {
				return refused
			}
			return nil
		})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the rotation did not wait for the scope change: err=%v", err)
	case <-time.After(2 * time.Second):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, refused) {
		t.Errorf("err=%v want the refusal for the new scope", err)
	}
	got, err := repo.FindByClientID(ctx, sa.ClientID)
	if err != nil || !repo.CheckSecret(got.ClientSecretHash, secret) {
		t.Errorf("the secret changed although the rotation was refused: err=%v", err)
	}
}
