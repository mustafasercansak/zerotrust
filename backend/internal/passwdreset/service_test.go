package passwdreset

import (
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/zerotrust/backend/internal/user"
)

// stubStore implements store for testing without a real database.
type stubStore struct {
	createToken  string
	createErr    error
	createUserID string
	consumeErr   error
	resetUserID  string
}

func (s *stubStore) Create(_ context.Context, userID string) (string, error) {
	s.createUserID = userID
	if s.createErr != nil {
		return "", s.createErr
	}
	if s.createToken != "" {
		return s.createToken, nil
	}
	return "raw-token", nil
}

func (s *stubStore) ConsumeAndReset(_ context.Context, _, _ string) (string, error) {
	if s.consumeErr != nil {
		return "", s.consumeErr
	}
	return s.resetUserID, nil
}

type stubSessions struct {
	err     error
	revoked []string
	ctxErr  error
}

func (s *stubSessions) RevokeAllForUser(ctx context.Context, userID string) error {
	s.revoked = append(s.revoked, userID)
	s.ctxErr = ctx.Err()
	return s.err
}

type stubUsers struct {
	user  *user.User
	err   error
	email string
}

func (s *stubUsers) FindByEmail(_ context.Context, email string) (*user.User, error) {
	s.email = email
	if s.err != nil {
		return nil, s.err
	}
	return s.user, nil
}

type stubMailer struct {
	err      error
	to       string
	resetURL string
}

func (m *stubMailer) SendPasswordReset(_ context.Context, to, resetURL string) error {
	m.to = to
	m.resetURL = resetURL
	return m.err
}

func (m *stubMailer) SendMFAEnrollmentCode(context.Context, string, string) error { return nil }
func (m *stubMailer) SendSecurityAlert(context.Context, string, string, string, string, string) error {
	return nil
}

// TestReset_TokenErrors verifies that all token-state errors are mapped to the
// single "invalid_token" sentinel that the handler returns to the caller.
// Exposing ErrExpired vs ErrUsed to the API would leak information.
func TestReset_TokenErrors(t *testing.T) {
	cases := []struct {
		name    string
		repoErr error
	}{
		{"not found", ErrNotFound},
		{"expired", ErrExpired},
		{"used", ErrUsed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			svc := &Service{repo: &stubStore{consumeErr: c.repoErr}}
			err := svc.Reset(context.Background(), "any-token", "Password1!")
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if err.Error() != "invalid_token" {
				t.Errorf("got %q, want %q", err.Error(), "invalid_token")
			}
		})
	}
}

// TestReset_DBError verifies that unexpected repository errors propagate
// unchanged so the caller can log and return a 500.
func TestReset_DBError(t *testing.T) {
	dbErr := errors.New("connection refused")
	svc := &Service{repo: &stubStore{consumeErr: dbErr}}
	err := svc.Reset(context.Background(), "any-token", "Password1!")
	if !errors.Is(err, dbErr) {
		t.Errorf("expected DB error to propagate, got %v", err)
	}
}

// TestReset_RevokesEverySignIn proves a reset also ends what the repository's
// transaction cannot reach (OIDC refresh tokens, open event streams), and only
// after the password really changed.
func TestReset_RevokesEverySignIn(t *testing.T) {
	sessions := &stubSessions{}
	svc := NewService(&stubStore{resetUserID: "u1"}, nil, nil, sessions)

	// The password is already changed at that point, so a client that hangs up
	// must not leave the old sign-ins alive.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := svc.Reset(ctx, "any-token", "Password1!"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if len(sessions.revoked) != 1 || sessions.revoked[0] != "u1" {
		t.Fatalf("revoked users=%v want [u1]", sessions.revoked)
	}
	if sessions.ctxErr != nil {
		t.Fatalf("revocation ran with a cancelled context: %v", sessions.ctxErr)
	}
}

func TestReset_FailedResetRevokesNothing(t *testing.T) {
	sessions := &stubSessions{}
	svc := NewService(&stubStore{consumeErr: ErrExpired}, nil, nil, sessions)
	if err := svc.Reset(context.Background(), "any-token", "Password1!"); err == nil {
		t.Fatal("expected an error for an expired token")
	}
	if len(sessions.revoked) != 0 {
		t.Fatalf("an invalid token must not end anyone's sessions, revoked=%v", sessions.revoked)
	}
}

// TestReset_RevocationFailureKeepsTheReset verifies the caller is not told that
// the link was invalid when the password did change.
func TestReset_RevocationFailureKeepsTheReset(t *testing.T) {
	svc := NewService(&stubStore{resetUserID: "u1"}, nil, nil, &stubSessions{err: errors.New("redis down")})
	if err := svc.Reset(context.Background(), "any-token", "Password1!"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
}

func TestSendReset(t *testing.T) {
	t.Run("unknown email stays silent", func(t *testing.T) {
		repo := &stubStore{}
		users := &stubUsers{err: user.ErrNotFound}
		mail := &stubMailer{}
		svc := NewService(repo, users, mail, &stubSessions{})

		if err := svc.SendReset(context.Background(), "missing@example.com", "https://app.example.com"); err != nil {
			t.Fatalf("SendReset error: %v", err)
		}
		if repo.createUserID != "" {
			t.Fatalf("repo should not create token for unknown user, got %q", repo.createUserID)
		}
		if mail.resetURL != "" {
			t.Fatalf("mailer should not be called, got %q", mail.resetURL)
		}
	})

	t.Run("repo create error returns", func(t *testing.T) {
		repo := &stubStore{createErr: errors.New("boom")}
		users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: "tr"}}
		mail := &stubMailer{}
		svc := NewService(repo, users, mail, &stubSessions{})

		err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com")
		if err == nil || err.Error() != "boom" {
			t.Fatalf("expected boom error, got %v", err)
		}
	})

	t.Run("sends a link to the frontend reset page", func(t *testing.T) {
		repo := &stubStore{createToken: "token-123"}
		users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: ""}}
		mail := &stubMailer{}
		svc := NewService(repo, users, mail, &stubSessions{})

		if err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com"); err != nil {
			t.Fatalf("SendReset error: %v", err)
		}
		if repo.createUserID != "u1" {
			t.Fatalf("createUserID=%q want=u1", repo.createUserID)
		}
		if mail.to != "user@example.com" {
			t.Fatalf("mail to=%q want=user@example.com", mail.to)
		}
		wantURL := "https://app.example.com/auth/reset-password?token=token-123"
		if mail.resetURL != wantURL {
			t.Fatalf("resetURL=%q want=%q", mail.resetURL, wantURL)
		}
	})

	t.Run("link does not depend on the user locale", func(t *testing.T) {
		repo := &stubStore{createToken: "token-456"}
		users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: "tr"}}
		mail := &stubMailer{}
		svc := NewService(repo, users, mail, &stubSessions{})

		if err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com"); err != nil {
			t.Fatalf("SendReset error: %v", err)
		}
		wantURL := "https://app.example.com/auth/reset-password?token=token-456"
		if mail.resetURL != wantURL {
			t.Fatalf("resetURL=%q want=%q", mail.resetURL, wantURL)
		}
	})

	t.Run("mailer error returns", func(t *testing.T) {
		repo := &stubStore{createToken: "token-789"}
		users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: "en"}}
		mail := &stubMailer{err: errors.New("smtp down")}
		svc := NewService(repo, users, mail, &stubSessions{})

		err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com")
		if err == nil || err.Error() != "smtp down" {
			t.Fatalf("expected smtp down error, got %v", err)
		}
	})
}

// TestSendReset_LinkMatchesAFrontendRoute opens the path from the mail in the
// router table of the SPA. An unknown path is redirected to the dashboard there,
// which would silently lose the reset token.
func TestSendReset_LinkMatchesAFrontendRoute(t *testing.T) {
	mail := &stubMailer{}
	users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: "tr"}}
	svc := NewService(&stubStore{}, users, mail, &stubSessions{})
	if err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com"); err != nil {
		t.Fatalf("SendReset error: %v", err)
	}
	link, err := url.Parse(mail.resetURL)
	if err != nil {
		t.Fatalf("parse %q: %v", mail.resetURL, err)
	}

	app, err := os.ReadFile("../../../frontend/src/App.tsx")
	if err != nil {
		t.Fatalf("read the frontend routes: %v", err)
	}
	if !strings.Contains(string(app), `path="`+link.Path+`"`) {
		t.Fatalf("the mail links to %s, which is not a route in App.tsx", link.Path)
	}
}

// TestSendReset_CooldownThrottlesRepeatSends proves a second SendReset within
// the cooldown window for the same email does not create another token or
// send another email — mitigating mailbox flooding and reset-token churn.
// (ISSUE_LIST #93)
func TestSendReset_CooldownThrottlesRepeatSends(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	repo := &stubStore{createToken: "token-1"}
	users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: "en"}}
	mail := &stubMailer{}
	svc := NewService(repo, users, mail, &stubSessions{})
	svc.SetRedis(rdb)

	if err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com"); err != nil {
		t.Fatalf("first SendReset error: %v", err)
	}
	if repo.createUserID != "u1" {
		t.Fatalf("expected first send to create a token, createUserID=%q", repo.createUserID)
	}

	repo.createUserID = ""
	mail.resetURL = ""
	if err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com"); err != nil {
		t.Fatalf("second SendReset error: %v", err)
	}
	if repo.createUserID != "" {
		t.Fatal("second send within cooldown must not create a new token")
	}
	if mail.resetURL != "" {
		t.Fatal("second send within cooldown must not send another email")
	}
}

func TestSendReset_CooldownIsPerEmail(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatalf("start miniredis: %v", err)
	}
	defer mr.Close()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})

	repo := &stubStore{createToken: "token-1"}
	users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: "en"}}
	mail := &stubMailer{}
	svc := NewService(repo, users, mail, &stubSessions{})
	svc.SetRedis(rdb)

	if err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com"); err != nil {
		t.Fatalf("first SendReset error: %v", err)
	}

	users.user = &user.User{ID: "u2", Email: "other@example.com", Locale: "en"}
	repo.createUserID = ""
	if err := svc.SendReset(context.Background(), "other@example.com", "https://app.example.com"); err != nil {
		t.Fatalf("second SendReset error: %v", err)
	}
	if repo.createUserID != "u2" {
		t.Fatalf("a different email must not be throttled by another address's cooldown, createUserID=%q", repo.createUserID)
	}
}

func TestSendReset_NoRedisConfiguredSendsEveryTime(t *testing.T) {
	repo := &stubStore{createToken: "token-1"}
	users := &stubUsers{user: &user.User{ID: "u1", Email: "user@example.com", Locale: "en"}}
	mail := &stubMailer{}
	svc := NewService(repo, users, mail, &stubSessions{})

	for i := 0; i < 2; i++ {
		repo.createUserID = ""
		if err := svc.SendReset(context.Background(), "user@example.com", "https://app.example.com"); err != nil {
			t.Fatalf("SendReset error: %v", err)
		}
		if repo.createUserID != "u1" {
			t.Fatal("without Redis configured, every request must send a fresh reset link")
		}
	}
}

func TestGenerateToken(t *testing.T) {
	tok1, err := generateToken()
	if err != nil {
		t.Fatalf("generateToken returned error: %v", err)
	}
	tok2, err := generateToken()
	if err != nil {
		t.Fatalf("generateToken returned error: %v", err)
	}

	if len(tok1) != 64 || len(tok2) != 64 {
		t.Fatalf("unexpected token lengths: %d, %d", len(tok1), len(tok2))
	}
	if _, err := hex.DecodeString(tok1); err != nil {
		t.Fatalf("token 1 is not valid hex: %v", err)
	}
	if _, err := hex.DecodeString(tok2); err != nil {
		t.Fatalf("token 2 is not valid hex: %v", err)
	}
	if tok1 == tok2 {
		t.Fatal("expected two generated tokens to differ")
	}
}

func TestReset_PasswordReuseForbidden(t *testing.T) {
	svc := &Service{repo: &stubStore{consumeErr: ErrPasswordReuseForbidden}}
	err := svc.Reset(context.Background(), "any-token", "Secret123!")
	if !errors.Is(err, ErrPasswordReuseForbidden) {
		t.Fatalf("expected ErrPasswordReuseForbidden error, got %v", err)
	}
}

func TestHashToken_Deterministic(t *testing.T) {
	h1 := hashToken("test-token-abc")
	h2 := hashToken("test-token-abc")
	if h1 != h2 {
		t.Fatal("hashToken should be deterministic")
	}
	if len(h1) != 64 {
		t.Fatalf("hash length=%d want=64 (SHA-256 hex)", len(h1))
	}
	if hashToken("a") == hashToken("b") {
		t.Fatal("different inputs must produce different hashes")
	}
}
