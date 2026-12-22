package testdb

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// URL returns TEST_DATABASE_URL after verifying that its database name is
// explicitly test-only. The check happens before callers connect, migrate, or
// execute destructive fixture cleanup.
func URL(t testing.TB) string {
	t.Helper()

	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	if err := ValidateDSN(dsn); err != nil {
		t.Fatalf("unsafe TEST_DATABASE_URL: %v", err)
	}
	return dsn
}

func ValidateDSN(dsn string) error {
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("parse database URL: %w", err)
	}
	return ValidateDatabaseName(config.ConnConfig.Database)
}

func ValidateDatabaseName(name string) error {
	normalized := strings.ToLower(strings.TrimSpace(name))
	if normalized == "test" ||
		strings.HasPrefix(normalized, "test_") ||
		strings.HasSuffix(normalized, "_test") ||
		strings.Contains(normalized, "_test_") {
		return nil
	}
	return fmt.Errorf(
		"database %q is not marked as a test database; use a dedicated name such as zerotrust_test",
		name,
	)
}

// WaitForLocks returns once n other connections of the test database wait for a
// lock. Tests use it to be sure that two transactions really overlap.
func WaitForLocks(t testing.TB, db *pgxpool.Pool, n int) {
	t.Helper()
	waiting := 0
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if waiting = Waiting(t, db); waiting >= n {
			return
		}
	}
	t.Fatalf("%d of %d transactions wait for a lock: they do not see each other", waiting, n)
}

// Waiting counts the connections of the test database that wait for a lock.
func Waiting(t testing.TB, db *pgxpool.Pool) int {
	t.Helper()
	var waiting int
	if err := db.QueryRow(context.Background(), `
		SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'
	`).Scan(&waiting); err != nil {
		t.Fatalf("read activity: %v", err)
	}
	return waiting
}
