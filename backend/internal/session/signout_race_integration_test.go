package session_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/internal/mfa"
	"github.com/zerotrust/backend/internal/passwdreset"
	"github.com/zerotrust/backend/internal/session"
	"github.com/zerotrust/backend/internal/testdb"
	"github.com/zerotrust/backend/internal/user"
	"github.com/zerotrust/backend/internal/webauthn"
	"github.com/zerotrust/backend/pkg/database"
	"github.com/zerotrust/backend/pkg/mailer"
	"github.com/zerotrust/backend/pkg/middleware"
	"golang.org/x/crypto/bcrypt"
)

// These tests run a password reset at every point of a login where it matters,
// with the real stores.

const (
	oldPassword = "Old-Password-1"
	newPassword = "New-Password-2"
)

// hookedUsers runs a function at two points of a login: after the old password
// was accepted and right before the session is created.
type hookedUsers struct {
	*user.Service
	afterPassword, beforeSession func()
}

func (h *hookedUsers) CheckPassword(hash, password string) bool {
	ok := h.Service.CheckPassword(hash, password)
	runOnce(&h.afterPassword)
	return ok
}

func (h *hookedUsers) GetPermissions(ctx context.Context, userID string) ([]string, error) {
	runOnce(&h.beforeSession)
	return h.Service.GetPermissions(ctx, userID)
}

// hookedMFA runs a function after the pending login was checked and before the
// second factor is changed.
type hookedMFA struct {
	*mfa.Service
	beforeSetup, beforeEnable func()
}

func (h *hookedMFA) Setup(ctx context.Context, userID string, generation int64, email, code string) (string, string, []string, error) {
	runOnce(&h.beforeSetup)
	return h.Service.Setup(ctx, userID, generation, email, code)
}

func (h *hookedMFA) VerifyAndEnable(ctx context.Context, userID string, generation int64, code, candidate string) error {
	runOnce(&h.beforeEnable)
	return h.Service.VerifyAndEnable(ctx, userID, generation, code, candidate)
}

func runOnce(f *func()) {
	if run := *f; run != nil {
		*f = nil
		run()
	}
}

type codeMailer struct {
	mailer.LogMailer
	code string
}

func (m *codeMailer) SendMFAEnrollmentCode(_ context.Context, _, code string) error {
	m.code = code
	return nil
}

type raceSettings struct {
	mfaRequired bool
	maxSessions int
}

func (s raceSettings) GetInt(_ context.Context, key string, def int) int {
	if key == "max_sessions_per_user" && s.maxSessions > 0 {
		return s.maxSessions
	}
	return def
}
func (raceSettings) GetString(_ context.Context, _ string, def string) string { return def }
func (s raceSettings) GetBool(_ context.Context, key string, def bool) bool {
	return def || (key == "global_mfa_required" && s.mfaRequired)
}

type raceEnv struct {
	t        *testing.T
	ctx      context.Context
	db       *pgxpool.Pool
	ks       *auth.KeyStore
	rdb      *redis.Client
	svc      *auth.Service
	users    *hookedUsers
	mfa      *hookedMFA
	mail     *codeMailer
	resets   *passwdreset.Repository
	sessions *session.Repository
	user     *user.User
}

func newRaceEnv(t *testing.T, mfaRequired bool) *raceEnv {
	t.Helper()
	return newRaceEnvWith(t, raceSettings{mfaRequired: mfaRequired})
}

func newRaceEnvWith(t *testing.T, settings raceSettings) *raceEnv {
	t.Helper()
	dsn := testdb.URL(t)
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR not set")
	}
	ctx := context.Background()
	if err := database.RunMigrations(dsn, "../../migrations"); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("database: %v", err)
	}
	t.Cleanup(db.Close)
	rdb := redis.NewClient(&redis.Options{Addr: addr, Password: os.Getenv("TEST_REDIS_PASSWORD")})
	t.Cleanup(func() { rdb.Close() })
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis: %v", err)
	}
	ks, err := auth.LoadOrGenerateKeyStore("", "", auth.AlgEdDSA)
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}

	e := &raceEnv{
		t: t, ctx: ctx, db: db, ks: ks, rdb: rdb, mail: &codeMailer{},
		users:    &hookedUsers{Service: user.NewService(user.NewRepository(db))},
		mfa:      &hookedMFA{Service: mfa.NewService(mfa.NewRepository(db), []byte("0123456789abcdef0123456789abcdef"), rdb)},
		resets:   passwdreset.NewRepository(db),
		sessions: session.NewRepository(db, session.NewEventHub()),
	}
	e.svc = auth.NewService(e.users, e.sessions, &integrationServiceAccountStore{}, rdb, ks, e.mfa, settings)
	e.svc.ConfigureSecurityAnomalies(nil, e.mail)

	hash, err := bcrypt.GenerateFromPassword([]byte(oldPassword), user.PasswordHashCost)
	if err != nil {
		t.Fatal(err)
	}
	e.user, err = user.NewRepository(db).Create(ctx, "race-"+uuid.NewString()+"@example.com", string(hash), "en")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return e
}

func (e *raceEnv) reset() error {
	token, err := e.resets.Create(e.ctx, e.user.ID)
	if err == nil {
		_, err = e.resets.ConsumeAndReset(e.ctx, token, newPassword)
	}
	return err
}

func (e *raceEnv) mustReset() {
	if err := e.reset(); err != nil {
		e.t.Errorf("reset: %v", err)
	}
}

func (e *raceEnv) login(password string) (*auth.LoginResult, error) {
	return e.loginFrom("ua", password)
}

func (e *raceEnv) loginFrom(userAgent, password string) (*auth.LoginResult, error) {
	return e.svc.Login(e.ctx, e.user.Email, password, "192.0.2.1:1", userAgent, nil)
}

func (e *raceEnv) access(pair *auth.TokenPair) error {
	claims, err := auth.ValidateAccessToken(e.ks, pair.AccessToken)
	if err != nil {
		return err
	}
	return e.svc.EvaluateAccess(e.ctx, claims, "192.0.2.1:1", "ua", nil)
}

func TestPasswordReset_DuringALogin(t *testing.T) {
	for name, hook := range map[string]func(*raceEnv){
		"after the password was checked": func(e *raceEnv) { e.users.afterPassword = e.mustReset },
		"before the session is created":  func(e *raceEnv) { e.users.beforeSession = e.mustReset },
	} {
		t.Run(name, func(t *testing.T) {
			e := newRaceEnv(t, false)
			hook(e)
			if res, err := e.login(oldPassword); !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Errorf("login with the old password: res=%+v err=%v want ErrInvalidCredentials", res, err)
			}
			if n := countActiveSessions(t, e.db, e.user.ID); n != 0 {
				t.Errorf("%d sessions survived the reset", n)
			}
			res, err := e.login(newPassword)
			if err != nil {
				t.Fatalf("login with the new password: %v", err)
			}
			if err := e.access(res.Pair); err != nil {
				t.Errorf("access after the new login: %v", err)
			}
		})
	}
}

// The old login hangs until the owner has reset the password and signed in again.
// Its refusal may not end the new session, neither as one of the same device nor
// as one too many.
func TestPasswordReset_ARefusedLoginLeavesTheNewSessionAlone(t *testing.T) {
	for name, tc := range map[string]struct {
		settings  raceSettings
		userAgent string
	}{
		"same device":           {raceSettings{}, "ua"},
		"one session at a time": {raceSettings{maxSessions: 1}, "another browser"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRaceEnvWith(t, tc.settings)
			var owner *auth.TokenPair
			e.users.beforeSession = func() {
				e.mustReset()
				res, err := e.loginFrom(tc.userAgent, newPassword)
				if err != nil {
					t.Errorf("login with the new password: %v", err)
					return
				}
				owner = res.Pair
			}
			if res, err := e.login(oldPassword); !errors.Is(err, auth.ErrInvalidCredentials) {
				t.Errorf("login with the old password: res=%+v err=%v want ErrInvalidCredentials", res, err)
			}
			if owner == nil {
				t.Fatal("no new session")
			}
			if _, err := e.svc.RefreshTokens(e.ctx, owner.RefreshToken, "192.0.2.1:1", tc.userAgent, nil); err != nil {
				t.Errorf("the owner's new session is gone: %v", err)
			}
		})
	}
}

// Logins with the old password and the reset run at the same time, without any
// agreed order. Whatever a login handed out must be worthless afterwards.
func TestPasswordReset_ConcurrentLogins(t *testing.T) {
	const rounds, logins = 6, 4
	for round := 0; round < rounds; round++ {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			t.Parallel()
			e := newRaceEnv(t, false)
			// One login is finished before the reset, so that there is always a token.
			first, err := e.login(oldPassword)
			if err != nil {
				t.Fatalf("first login: %v", err)
			}
			pairs := make(chan *auth.TokenPair, logins+1)
			pairs <- first.Pair
			var wg sync.WaitGroup
			for i := 0; i < logins; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					time.Sleep(time.Duration(i*70+round*15) * time.Millisecond)
					res, err := e.login(oldPassword)
					if err == nil {
						pairs <- res.Pair
					} else if !errors.Is(err, auth.ErrInvalidCredentials) {
						t.Errorf("login: %v", err)
					}
				}()
			}
			e.mustReset()
			wg.Wait()
			close(pairs)
			for pair := range pairs {
				if err := e.access(pair); !errors.Is(err, auth.ErrInvalidToken) {
					t.Errorf("access token of the old password: err=%v want ErrInvalidToken", err)
				}
				if _, err := e.svc.RefreshTokens(e.ctx, pair.RefreshToken, "192.0.2.1:1", "ua", nil); !errors.Is(err, auth.ErrInvalidToken) {
					t.Errorf("refresh token of the old password: err=%v want ErrInvalidToken", err)
				}
			}
			if n := countActiveSessions(t, e.db, e.user.ID); n != 0 {
				t.Errorf("%d sessions survived the reset", n)
			}
		})
	}
}

// The reset must win over a login that is setting up the second factor: the
// account's next login may not meet a factor chosen with the old password.
func TestPasswordReset_DuringTheEnrolment(t *testing.T) {
	for _, point := range []string{"before the emailed code", "during the setup", "before the first code", "during the activation"} {
		t.Run(point, func(t *testing.T) {
			e := newRaceEnv(t, true)
			res, err := e.login(oldPassword)
			if err != nil || !res.MFAEnrollmentRequired {
				t.Fatalf("login: res=%+v err=%v", res, err)
			}
			switch point {
			case "before the emailed code":
				e.mustReset()
			case "during the setup":
				e.mfa.beforeSetup = e.mustReset
			}
			setup, err := e.svc.MFAEnroll(e.ctx, res.MFAPendingToken, e.mail.code)
			if point == "before the emailed code" || point == "during the setup" {
				if !errors.Is(err, auth.ErrInvalidCredentials) {
					t.Errorf("setup: err=%v want ErrInvalidCredentials", err)
				}
			} else {
				if err != nil {
					t.Fatalf("setup: %v", err)
				}
				if point == "before the first code" {
					e.mustReset()
				} else {
					e.mfa.beforeEnable = e.mustReset
				}
				code, err := totp.GenerateCode(setup.Secret, time.Now())
				if err != nil {
					t.Fatal(err)
				}
				if pair, err := e.svc.MFAChallenge(e.ctx, res.MFAPendingToken, code); !errors.Is(err, auth.ErrInvalidCredentials) {
					t.Errorf("activation: pair=%v err=%v want ErrInvalidCredentials", pair, err)
				}
			}

			// The setup of a refused login leaves no trace; a later point shows that a
			// setup is visible here at all.
			wantRows := 1
			if point == "before the emailed code" || point == "during the setup" {
				wantRows = 0
			}
			var rows int
			if err := e.db.QueryRow(e.ctx, `SELECT count(*) FROM user_mfa WHERE user_id = $1`, e.user.ID).Scan(&rows); err != nil || rows != wantRows {
				t.Errorf("stored setups=%d err=%v want %d", rows, err, wantRows)
			}
			if enabled, err := e.mfa.IsEnabled(e.ctx, e.user.ID); err != nil || enabled {
				t.Errorf("the factor of the old login is active: enabled=%v err=%v", enabled, err)
			}
			if n := countActiveSessions(t, e.db, e.user.ID); n != 0 {
				t.Errorf("%d sessions survived the reset", n)
			}
			if res, err := e.login(newPassword); err != nil || !res.MFAEnrollmentRequired {
				t.Errorf("the owner should be asked to set up a factor: res=%+v err=%v", res, err)
			}
		})
	}
}

// The reset has changed the user but not committed yet when the session is stored.
func TestCreate_WaitsForARunningSignOut(t *testing.T) {
	e := newRaceEnv(t, false)
	tx, err := e.db.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(e.ctx) //nolint:errcheck
	if _, err := tx.Exec(e.ctx, `UPDATE users SET auth_generation = auth_generation + 1 WHERE id = $1`, e.user.ID); err != nil {
		t.Fatal(err)
	}
	created := make(chan error, 1)
	go func() {
		created <- e.sessions.Create(e.ctx, testLogin(e.user.ID, hashRefreshToken(uuid.NewString()), "127.0.0.1", "ua", nil, time.Now().Add(time.Hour)))
	}()
	testdb.WaitForLocks(t, e.db, 1)
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-created; !errors.Is(err, user.ErrSignedOut) {
		t.Errorf("err=%v want ErrSignedOut", err)
	}
	if n := countActiveSessions(t, e.db, e.user.ID); n != 0 {
		t.Errorf("%d sessions survived the sign-out", n)
	}
}

// The other order: a refresh is under way when the user is signed out everywhere.
func TestRotateSession_SignOutDuringTheRotation(t *testing.T) {
	e := newRaceEnv(t, false)
	oldHash, newHash := hashRefreshToken(uuid.NewString()), hashRefreshToken(uuid.NewString())
	if err := e.sessions.Create(e.ctx, testLogin(e.user.ID, oldHash, "127.0.0.1", "ua", nil, time.Now().Add(time.Hour))); err != nil {
		t.Fatalf("create: %v", err)
	}
	revoked := make(chan error, 1)
	err := e.sessions.RotateSession(e.ctx, oldHash, func(auth.StoredSession) (string, string, string, map[string]string, error) {
		go func() { revoked <- e.sessions.RevokeAllForUser(e.ctx, e.user.ID) }()
		testdb.WaitForLocks(t, e.db, 1)
		return newHash, "127.0.0.1", "ua", nil, nil
	})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if err := <-revoked; err != nil {
		t.Fatalf("sign out: %v", err)
	}
	if n := countActiveSessions(t, e.db, e.user.ID); n != 0 {
		t.Errorf("%d sessions survived the sign-out", n)
	}
	err = e.sessions.RotateSession(e.ctx, newHash, func(auth.StoredSession) (string, string, string, map[string]string, error) {
		t.Error("a session of the old generation was offered for a refresh")
		return "", "", "", nil, errors.New("refused")
	})
	if !errors.Is(err, user.ErrSignedOut) {
		t.Errorf("refresh after the sign-out: err=%v want ErrSignedOut", err)
	}
}

// A login that ends the user's other sessions meets another change of several
// sessions. The login has locked the session of its device and waits for the
// current one; the other change reaches the sessions in the opposite order.
func TestCreate_DoesNotBlockWithOtherChangesOfSeveralSessions(t *testing.T) {
	for name, change := range map[string]func(e *raceEnv, currentHash string) error{
		"sign out the others": func(e *raceEnv, currentHash string) error {
			return e.sessions.RevokeOtherSessions(e.ctx, e.user.ID, currentHash)
		},
		"end abandoned logins": func(e *raceEnv, _ string) error {
			_, err := e.sessions.RevokeStaleInitialSessions(e.ctx)
			return err
		},
		"delete old sessions": func(e *raceEnv, _ string) error {
			_, err := e.sessions.DeleteExpired(e.ctx)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRaceEnv(t, false)
			login := func(userAgent string) auth.NewSession {
				return testLogin(e.user.ID, hashRefreshToken(uuid.NewString()), "127.0.0.1", userAgent, nil, time.Now().Add(time.Hour))
			}
			current, another, device := login("current"), login("another"), login("device")
			for _, s := range []auth.NewSession{current, another, device} {
				if err := e.sessions.Create(e.ctx, s); err != nil {
					t.Fatalf("create: %v", err)
				}
			}
			// Old enough for both clean-ups, except the current session.
			if _, err := e.db.Exec(e.ctx, `
				UPDATE sessions SET created_at = now() - interval '8 minutes' WHERE user_id = $1 AND refresh_token_hash <> $2
			`, e.user.ID, current.TokenHash); err != nil {
				t.Fatal(err)
			}
			hold, err := e.db.Begin(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer hold.Rollback(e.ctx) //nolint:errcheck
			if _, err := hold.Exec(e.ctx, `SELECT 1 FROM sessions WHERE refresh_token_hash = $1 FOR UPDATE`, current.TokenHash); err != nil {
				t.Fatal(err)
			}

			created, changed := make(chan error, 1), make(chan error, 1)
			next := login("device")
			next.MaxSessions = 1
			go func() { created <- e.sessions.Create(e.ctx, next) }()
			testdb.WaitForLocks(t, e.db, 1)
			go func() { changed <- change(e, current.TokenHash) }()
			// The other change now waits as well, or it did not have to.
			for deadline := time.Now().Add(10 * time.Second); len(changed) == 0 && testdb.Waiting(t, e.db) < 2; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the other change neither waits nor ends")
				}
			}
			if err := hold.Commit(e.ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-created; err != nil {
				t.Errorf("login: %v", err)
			}
			if err := <-changed; err != nil {
				t.Errorf("other change: %v", err)
			}
		})
	}
}

// "Sign out the others" waits for a refresh of the session that asks for it and
// must still recognise that session under its new hash.
func TestRevokeOtherSessions_KeepsASessionThatWasJustRefreshed(t *testing.T) {
	e := newRaceEnv(t, false)
	oldHash, newHash, otherHash := hashRefreshToken(uuid.NewString()), hashRefreshToken(uuid.NewString()), hashRefreshToken(uuid.NewString())
	for hash, userAgent := range map[string]string{oldHash: "ua", otherHash: "another"} {
		if err := e.sessions.Create(e.ctx, testLogin(e.user.ID, hash, "127.0.0.1", userAgent, nil, time.Now().Add(time.Hour))); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	revoked := make(chan error, 1)
	err := e.sessions.RotateSession(e.ctx, oldHash, func(auth.StoredSession) (string, string, string, map[string]string, error) {
		go func() { revoked <- e.sessions.RevokeOtherSessions(e.ctx, e.user.ID, oldHash) }()
		testdb.WaitForLocks(t, e.db, 1)
		return newHash, "127.0.0.1", "ua", nil, nil
	})
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if err := <-revoked; err != nil {
		t.Fatalf("sign out the others: %v", err)
	}
	if _, err := e.sessions.FindUserIDByHash(e.ctx, newHash); err != nil {
		t.Errorf("own session: %v", err)
	}
	if _, err := e.sessions.FindUserIDByHash(e.ctx, otherHash); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("other session: err=%v want ErrNotFound", err)
	}
}

// A passkey registration that began before the reset is stored after it.
func TestPasskeyInsert_WaitsForARunningSignOut(t *testing.T) {
	e := newRaceEnv(t, false)
	tx, err := e.db.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(e.ctx) //nolint:errcheck
	if _, err := tx.Exec(e.ctx, `UPDATE users SET auth_generation = auth_generation + 1 WHERE id = $1`, e.user.ID); err != nil {
		t.Fatal(err)
	}
	passkeys := webauthn.NewRepository(e.db)
	stored := make(chan error, 1)
	go func() {
		stored <- passkeys.Insert(e.ctx, e.user.ID, e.user.AuthGeneration, uuid.NewString(), []byte("{}"), 0, "old login")
	}()
	testdb.WaitForLocks(t, e.db, 1)
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-stored; !errors.Is(err, user.ErrSignedOut) {
		t.Errorf("err=%v want ErrSignedOut", err)
	}
	if data, err := passkeys.ListData(e.ctx, e.user.ID); err != nil || len(data) != 0 {
		t.Errorf("passkeys=%d err=%v want none", len(data), err)
	}
}

// The step-up of a login counts for requests of its live session only.
func TestStepUp_FollowsTheSession(t *testing.T) {
	e := newRaceEnv(t, false)
	const ip, ua = "192.0.2.1:1", "ua"
	res, err := e.login(oldPassword)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	claims, err := auth.ValidateAccessToken(e.ks, res.Pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := middleware.MarkRecentMFA(e.ctx, e.rdb, claims, time.Minute); err != nil {
		t.Fatal(err)
	}
	guarded := middleware.Authenticate(e.ks, e.svc)(middleware.RequireRecentMFA(hasFactor{e.mfa}, e.rdb, e.sessions, time.Minute)(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))
	check := func(name string, pair *auth.TokenPair, refreshToken string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.RemoteAddr = ip
		req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
		if refreshToken != "" {
			req.AddCookie(&http.Cookie{Name: "refresh_token", Value: refreshToken})
		}
		rr := httptest.NewRecorder()
		guarded.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Errorf("%s: status=%d body=%s want %d", name, rr.Code, rr.Body.String(), want)
		}
	}
	first := res.Pair
	check("own session", first, first.RefreshToken, http.StatusNoContent)
	check("access token alone", first, "", http.StatusUnauthorized)

	other, err := e.loginFrom("another browser", oldPassword)
	if err != nil {
		t.Fatalf("second login: %v", err)
	}
	check("cookie of another session", first, other.Pair.RefreshToken, http.StatusUnauthorized)

	second, err := e.svc.RefreshTokens(e.ctx, first.RefreshToken, ip, ua, nil)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	check("after a refresh", second, second.RefreshToken, http.StatusNoContent)
	check("sent just before the refresh", first, first.RefreshToken, http.StatusNoContent)
	if _, err := e.db.Exec(e.ctx, `UPDATE sessions SET last_used_at = now() - interval '1 minute' WHERE refresh_token_hash = $1`, auth.HashRefreshToken(first.RefreshToken)); err != nil {
		t.Fatal(err)
	}
	check("long after the refresh", second, first.RefreshToken, http.StatusUnauthorized)

	if err := e.sessions.Revoke(e.ctx, auth.HashRefreshToken(second.RefreshToken)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	check("after this session was revoked", second, second.RefreshToken, http.StatusUnauthorized)
}

// hasFactor makes the user one with a second factor.
type hasFactor struct{ auth.MFAChecker }

func (hasFactor) IsEnabled(context.Context, string) (bool, error) { return true, nil }
