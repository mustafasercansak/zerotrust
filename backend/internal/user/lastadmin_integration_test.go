package user

import (
	"errors"
	"strings"
	"sync"
	"testing"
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
	sets := [][]string{{"user"}, {"admin"}, {"admin", "user"}}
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
