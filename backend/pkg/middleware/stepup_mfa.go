package middleware

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/auth"
)

const defaultStepUpMFAWindow = 10 * time.Minute

const (
	// stepUpMaxFailedAttempts is how many wrong step-up codes a user may submit
	// within stepUpAttemptWindow before further attempts are blocked. (#38)
	stepUpMaxFailedAttempts = 5
	stepUpAttemptWindow     = 10 * time.Minute
)

func stepUpAttemptsKey(userID string) string {
	return "mfa:stepup:fails:" + userID
}

// stepUpAttemptsExceeded reports whether the user has exhausted their step-up
// code attempts. Redis errors fail open to preserve availability.
func stepUpAttemptsExceeded(ctx context.Context, rdb *redis.Client, userID string) bool {
	n, err := rdb.Get(ctx, stepUpAttemptsKey(userID)).Int()
	if err != nil {
		return false
	}
	return n >= stepUpMaxFailedAttempts
}

// recordStepUpFailure increments the user's failed step-up counter, setting the
// expiry window on the first failure.
func recordStepUpFailure(ctx context.Context, rdb *redis.Client, userID string) {
	key := stepUpAttemptsKey(userID)
	n, err := rdb.Incr(ctx, key).Result()
	if err != nil {
		return
	}
	if n == 1 {
		rdb.Expire(ctx, key, stepUpAttemptWindow)
	}
}

func clearStepUpFailures(ctx context.Context, rdb *redis.Client, userID string) {
	rdb.Del(ctx, stepUpAttemptsKey(userID))
}

// LiveSessions looks up the browser session behind a request. *session.Repository
// satisfies it.
type LiveSessions interface {
	IsLive(ctx context.Context, userID, loginID, refreshTokenHash string) (bool, error)
}

// HasLiveSession reports whether the request comes from the browser session of
// these claims: it carries the session's refresh cookie, and the session was not
// ended meanwhile. An access token alone, which stays valid until it expires and
// may also come in a header, must not profit from a step-up.
func HasLiveSession(r *http.Request, sessions LiveSessions, claims *auth.Claims) (bool, error) {
	c, err := r.Cookie("refresh_token")
	if err != nil || c.Value == "" || claims.LoginID == "" {
		return false, nil
	}
	if sessions == nil {
		return false, errors.New("sessions_not_configured")
	}
	return sessions.IsLive(r.Context(), claims.UserID, claims.LoginID, auth.HashRefreshToken(c.Value))
}

// refuseWithoutSession answers a request that has no live session and reports
// whether it did. 401 makes the browser refresh its tokens or sign in again.
func refuseWithoutSession(w http.ResponseWriter, r *http.Request, sessions LiveSessions, claims *auth.Claims) bool {
	live, err := HasLiveSession(r, sessions, claims)
	switch {
	case err != nil:
		slog.Error("step-up refused: the session could not be read", "user_id", claims.UserID, "error", err)
		writeError(w, http.StatusServiceUnavailable, "mfa_unavailable")
	case !live:
		writeError(w, http.StatusUnauthorized, "unauthorized")
	default:
		return false
	}
	return true
}

// RequireLiveSession admits only requests of a live browser session. It guards the
// endpoints that create a step-up proof.
func RequireLiveSession(sessions LiveSessions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := ClaimsFrom(r.Context())
			if claims == nil {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if !refuseWithoutSession(w, r, sessions, claims) {
				next.ServeHTTP(w, r)
			}
		})
	}
}

// RequireRecentMFA enforces a recent second-factor proof for sensitive actions,
// given in the live browser session that sends the request.
// If no recent proof exists for the current session, callers must send
// X-MFA-Code with a valid live TOTP code, or confirm first through
// /mfa/step-up (TOTP) or /webauthn/step-up (passkey). Pass StepUpFactors as mfa
// so that both kinds of factor count.
func RequireRecentMFA(mfa auth.MFAChecker, rdb *redis.Client, sessions LiveSessions, window time.Duration) func(http.Handler) http.Handler {
	if window <= 0 {
		window = defaultStepUpMFAWindow
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := ClaimsFrom(r.Context())
			if claims == nil {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if mfa == nil || rdb == nil {
				writeError(w, http.StatusServiceUnavailable, "mfa_unavailable")
				return
			}
			enabled, err := mfa.IsEnabled(r.Context(), claims.UserID)
			if err != nil {
				writeFactorsUnknown(w, claims.UserID, err)
				return
			}
			if !enabled {
				writeError(w, http.StatusForbidden, "mfa_required")
				return
			}

			// Before the code is looked at, so that none is used up in vain.
			if refuseWithoutSession(w, r, sessions, claims) {
				return
			}
			if HasRecentMFA(r.Context(), rdb, claims) {
				next.ServeHTTP(w, r)
				return
			}

			code := strings.TrimSpace(r.Header.Get("X-MFA-Code"))
			if code == "" {
				writeError(w, http.StatusForbidden, "mfa_required")
				return
			}

			// Per-user brute-force guard on step-up codes (#38). TOTP rotation
			// already makes blind guessing impractical; this is defense in depth.
			if stepUpAttemptsExceeded(r.Context(), rdb, claims.UserID) {
				writeError(w, http.StatusTooManyRequests, "too_many_attempts")
				return
			}

			if !mfa.ValidateStepUp(r.Context(), claims.UserID, code) {
				recordStepUpFailure(r.Context(), rdb, claims.UserID)
				writeError(w, http.StatusForbidden, "mfa_required")
				return
			}

			// Successful step-up clears the failure counter.
			clearStepUpFailures(r.Context(), rdb, claims.UserID)

			if err := MarkRecentMFA(r.Context(), rdb, claims, window); err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireRecentMFAIfEnabled enforces the same recent second-factor proof as
// RequireRecentMFA, but only for users who have MFA enabled. Users without MFA
// pass through, so first-time enrollment (/mfa/setup, /mfa/verify) and passkey
// registration remain possible; once MFA is on, the sensitive routes behind
// this middleware require step-up (#81).
func RequireRecentMFAIfEnabled(mfa auth.MFAChecker, rdb *redis.Client, sessions LiveSessions, window time.Duration) func(http.Handler) http.Handler {
	enforced := RequireRecentMFA(mfa, rdb, sessions, window)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims := ClaimsFrom(r.Context())
			if claims == nil {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if mfa == nil || rdb == nil {
				writeError(w, http.StatusServiceUnavailable, "mfa_unavailable")
				return
			}
			enabled, err := mfa.IsEnabled(r.Context(), claims.UserID)
			if err != nil {
				writeFactorsUnknown(w, claims.UserID, err)
				return
			}
			if !enabled {
				next.ServeHTTP(w, r)
				return
			}
			enforced(next).ServeHTTP(w, r)
		})
	}
}

// writeFactorsUnknown refuses a request whose user may or may not have a second
// factor: passing it on would skip the confirmation.
func writeFactorsUnknown(w http.ResponseWriter, userID string, err error) {
	slog.Error("step-up refused: second factors could not be read", "user_id", userID, "error", err)
	writeError(w, http.StatusServiceUnavailable, "mfa_unavailable")
}

// recentMFAKey is the Redis key that marks a session as recently confirmed with a
// second factor. The login ID stays the same for as long as the session lives, so
// the proof outlasts token refreshes and never moves to another session.
func recentMFAKey(claims *auth.Claims) string {
	return "mfa:recent:" + claims.UserID + ":" + claims.LoginID
}

// HasRecentMFA reports whether the session of these claims has an active step-up
// proof in Redis. Returns false on any error or missing data. Check HasLiveSession
// as well before relying on it.
func HasRecentMFA(ctx context.Context, rdb *redis.Client, claims *auth.Claims) bool {
	if rdb == nil || claims == nil || claims.UserID == "" || claims.LoginID == "" {
		return false
	}
	exists, err := rdb.Exists(ctx, recentMFAKey(claims)).Result()
	return err == nil && exists > 0
}

// MarkRecentMFA marks the session of these claims as recently MFA-verified.
func MarkRecentMFA(ctx context.Context, rdb *redis.Client, claims *auth.Claims, window time.Duration) error {
	if rdb == nil {
		return errors.New("redis_not_configured")
	}
	if claims == nil || claims.UserID == "" || claims.LoginID == "" {
		return errors.New("missing_mfa_marker_fields")
	}
	if window <= 0 {
		window = defaultStepUpMFAWindow
	}
	return rdb.Set(ctx, recentMFAKey(claims), "1", window).Err()
}

// PasskeyChecker reports whether a user has registered a passkey.
type PasskeyChecker interface {
	HasCredentials(ctx context.Context, userID string) (bool, error)
}

// StepUpFactors combines both kinds of second factor for the step-up checks: a
// user has MFA when a TOTP app or a passkey is registered. totp may be nil when
// TOTP is disabled by configuration.
func StepUpFactors(totp auth.MFAChecker, passkeys PasskeyChecker) auth.MFAChecker {
	return &stepUpFactors{totp: totp, passkeys: passkeys}
}

type stepUpFactors struct {
	totp     auth.MFAChecker
	passkeys PasskeyChecker
}

var errTOTPDisabled = errors.New("totp_disabled")

// IsEnabled is certain as soon as one factor is found; otherwise both answers are
// needed.
func (f *stepUpFactors) IsEnabled(ctx context.Context, userID string) (bool, error) {
	var totpErr error
	if f.totp != nil {
		enabled, err := f.totp.IsEnabled(ctx, userID)
		if enabled && err == nil {
			return true, nil
		}
		totpErr = err
	}
	registered, err := f.passkeys.HasCredentials(ctx, userID)
	if registered && err == nil {
		return true, nil
	}
	return false, errors.Join(totpErr, err)
}

func (f *stepUpFactors) Validate(ctx context.Context, userID, code string) bool {
	return f.totp != nil && f.totp.Validate(ctx, userID, code)
}

func (f *stepUpFactors) ValidateStepUp(ctx context.Context, userID, code string) bool {
	return f.totp != nil && f.totp.ValidateStepUp(ctx, userID, code)
}

func (f *stepUpFactors) Setup(ctx context.Context, userID string, generation int64, email, currentCode string) (string, string, []string, error) {
	if f.totp == nil {
		return "", "", nil, errTOTPDisabled
	}
	return f.totp.Setup(ctx, userID, generation, email, currentCode)
}

func (f *stepUpFactors) VerifyAndEnable(ctx context.Context, userID string, generation int64, code, candidate string) error {
	if f.totp == nil {
		return errTOTPDisabled
	}
	return f.totp.VerifyAndEnable(ctx, userID, generation, code, candidate)
}
