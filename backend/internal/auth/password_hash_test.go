package auth

import (
	"context"
	"testing"

	"github.com/zerotrust/backend/internal/user"
	"golang.org/x/crypto/bcrypt"
)

type upgradingUserReader struct {
	waLoginUserReader
	stored   string
	replaced string // hash the new one was meant to replace
}

func (r *upgradingUserReader) CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

func (r *upgradingUserReader) UpgradePasswordHash(_ context.Context, _, currentHash, newHash string) error {
	r.replaced, r.stored = currentHash, newHash
	return nil
}

func TestLogin_UpgradesAWeakPasswordHash(t *testing.T) {
	if cost, _ := bcrypt.Cost([]byte(dummyPasswordHash)); cost != 12 {
		t.Fatalf("dummy hash cost=%d want 12, like stored passwords", cost)
	}
	weak, err := bcrypt.GenerateFromPassword([]byte("right"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := newLockoutService(t)
	reader := &upgradingUserReader{waLoginUserReader: waLoginUserReader{u: &user.User{
		ID: "u1", Email: "user@example.com", IsActive: true, PasswordHash: string(weak),
	}}}
	base.users = reader

	if err := tryLogin(base, "wrong", "192.0.2.1"); err == nil || reader.stored != "" {
		t.Fatalf("wrong password: err=%v stored=%q", err, reader.stored)
	}
	if err := tryLogin(base, "right", "192.0.2.1"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if cost, err := bcrypt.Cost([]byte(reader.stored)); err != nil || cost != 12 || !reader.CheckPassword(reader.stored, "right") {
		t.Fatalf("stored hash: cost=%d err=%v", cost, err)
	}
	// Without it a reset that happened in the meantime would be undone.
	if reader.replaced != string(weak) {
		t.Errorf("the upgrade did not name the hash that was checked: %q", reader.replaced)
	}
	reader.u.PasswordHash, reader.stored = reader.stored, ""
	if err := tryLogin(base, "right", "192.0.2.1"); err != nil || reader.stored != "" {
		t.Fatalf("a current hash was written again: err=%v stored=%q", err, reader.stored)
	}
}
