package user

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/zerotrust/backend/internal/testdb"
)

func TestSetRoles_LastAdminInvariant(t *testing.T) {
	repo, pool, ctx := setupUserRepository(t)
	defer pool.Close()

	a1, err := repo.Create(ctx, "admin1@example.com", "hash", "en")
	if err != nil {
		t.Fatalf("create a1: %v", err)
	}
	a2, err := repo.Create(ctx, "admin2@example.com", "hash", "en")
	if err != nil {
		t.Fatalf("create a2: %v", err)
	}
	if err := repo.AssignRoleByName(ctx, a1.ID, "admin"); err != nil {
		t.Fatalf("assign a1 admin: %v", err)
	}
	if err := repo.AssignRoleByName(ctx, a2.ID, "admin"); err != nil {
		t.Fatalf("assign a2 admin: %v", err)
	}

	// Demoting the first admin is fine — one active admin remains.
	if _, err := repo.SetRoles(ctx, a1.ID, []string{}); err != nil {
		t.Fatalf("demoting non-last admin should succeed, got %v", err)
	}

	// Demoting the now-last admin must be rejected and rolled back.
	if _, err := repo.SetRoles(ctx, a2.ID, []string{}); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("expected ErrLastAdmin demoting last admin, got %v", err)
	}
	got, err := repo.FindByID(ctx, a2.ID)
	if err != nil {
		t.Fatalf("find a2: %v", err)
	}
	foundAdmin := false
	for _, r := range got.Roles {
		if r == "admin" {
			foundAdmin = true
		}
	}
	if !foundAdmin {
		t.Fatal("last admin's admin role must be preserved after rejected demotion (rollback)")
	}
}

func TestSetActive_LastAdminInvariant(t *testing.T) {
	repo, pool, ctx := setupUserRepository(t)
	defer pool.Close()

	a1, err := repo.Create(ctx, "onlyadmin@example.com", "hash", "en")
	if err != nil {
		t.Fatalf("create a1: %v", err)
	}
	if err := repo.AssignRoleByName(ctx, a1.ID, "admin"); err != nil {
		t.Fatalf("assign admin: %v", err)
	}

	// Deactivating the only active admin must be rejected.
	if _, err := repo.SetActive(ctx, a1.ID, false); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("expected ErrLastAdmin deactivating last admin, got %v", err)
	}
	got, err := repo.FindByID(ctx, a1.ID)
	if err != nil {
		t.Fatalf("find a1: %v", err)
	}
	if !got.IsActive {
		t.Fatal("last admin must remain active after rejected deactivation (rollback)")
	}
}

// The audit log chains the changes: what one replaced is what another one stored.
func TestSetRoles_ConcurrentChangesReportWhatTheyReplaced(t *testing.T) {
	repo, pool, ctx := setupUserRepository(t)
	defer pool.Close()
	u, err := repo.Create(ctx, "roles-race@example.com", "hash", "en")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// Another administrator, so that every one of the changes is allowed.
	other, err := repo.Create(ctx, "other-admin@example.com", "hash", "en")
	if err != nil {
		t.Fatalf("create the other admin: %v", err)
	}
	if err := repo.AssignRoleByName(ctx, other.ID, "admin"); err != nil {
		t.Fatalf("assign admin: %v", err)
	}
	if _, err := repo.SetRoles(ctx, u.ID, nil); err != nil {
		t.Fatalf("clear roles: %v", err)
	}
	// Both changes start while the row is held, so that they really overlap.
	hold, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Rollback(ctx) //nolint:errcheck
	if _, err := hold.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, u.ID); err != nil {
		t.Fatal(err)
	}
	sets := [][]string{{"user"}, {"admin"}}
	replaced := make(chan string, len(sets))
	var wg sync.WaitGroup
	for _, roles := range sets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			before, err := repo.SetRoles(ctx, u.ID, roles)
			if err != nil {
				t.Errorf("SetRoles %v: %v", roles, err)
				return
			}
			replaced <- strings.Join(before, ",")
		}()
	}
	testdb.WaitForLocks(t, pool, len(sets))
	if err := hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(replaced)
	seen := map[string]bool{}
	for roles := range replaced {
		if seen[roles] {
			t.Errorf("two changes claim to have replaced %q", roles)
		}
		seen[roles] = true
	}
	for _, want := range []bool{true, false} {
		if before, err := repo.SetActive(ctx, u.ID, !want); err != nil || before != want {
			t.Errorf("SetActive: before=%v err=%v want %v", before, err, want)
		}
	}
}

// Two administrators are taken away at the same time, each by its own change. Both
// changes have counted the administrators that are left before either is stored.
func TestLastAdmin_ConcurrentChangesOfDifferentAdmins(t *testing.T) {
	removeRole := func(r *Repository, ctx context.Context, id string) error {
		_, err := r.SetRoles(ctx, id, []string{"user"})
		return err
	}
	deactivate := func(r *Repository, ctx context.Context, id string) error {
		_, err := r.SetActive(ctx, id, false)
		return err
	}
	deactivateBulk := func(r *Repository, ctx context.Context, id string) error {
		_, err := r.BulkSetActive(ctx, []string{id}, false)
		return err
	}
	type change = func(*Repository, context.Context, string) error
	for name, changes := range map[string][2]change{
		"role and role":     {removeRole, removeRole},
		"status and status": {deactivate, deactivate},
		"bulk and bulk":     {deactivateBulk, deactivateBulk},
		"role and status":   {removeRole, deactivate},
		"status and bulk":   {deactivate, deactivateBulk},
	} {
		t.Run(name, func(t *testing.T) {
			repo, pool, ctx := setupUserRepository(t)
			defer pool.Close()
			var ids [2]string
			for i, email := range []string{"first-admin@example.com", "second-admin@example.com"} {
				u, err := repo.Create(ctx, email, "hash", "en")
				if err != nil {
					t.Fatalf("create: %v", err)
				}
				if err := repo.AssignRoleByName(ctx, u.ID, "admin"); err != nil {
					t.Fatalf("assign admin: %v", err)
				}
				ids[i] = u.ID
			}
			// Reading and row locks still work, storing has to wait.
			hold, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Rollback(ctx) //nolint:errcheck
			if _, err := hold.Exec(ctx, `LOCK TABLE users, user_roles IN SHARE MODE`); err != nil {
				t.Fatal(err)
			}
			results := make(chan error, 2)
			for i, change := range changes {
				go func() { results <- change(repo, ctx, ids[i]) }()
			}
			testdb.WaitForLocks(t, pool, 2)
			if err := hold.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			refused := 0
			for range changes {
				if err := <-results; errors.Is(err, ErrLastAdmin) {
					refused++
				} else if err != nil {
					t.Errorf("change: %v", err)
				}
			}
			var left int
			if err := pool.QueryRow(ctx, `
				SELECT count(*) FROM users u JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id
				WHERE r.name = 'admin' AND u.is_active
			`).Scan(&left); err != nil {
				t.Fatal(err)
			}
			if left != 1 || refused != 1 {
				t.Errorf("active administrators=%d refused changes=%d want 1 and 1", left, refused)
			}
		})
	}
}
