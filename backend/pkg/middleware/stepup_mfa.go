package middleware

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

// RequireRecentMFA enforces a recent second-factor proof for sensitive actions.
// If no recent proof exists for the current session, callers must send
// X-MFA-Code with a valid live TOTP code, or confirm first through
// /mfa/step-up (TOTP) or /webauthn/step-up (passkey). Pass StepUpFactors as mfa
// so that both kinds of factor count.
func RequireRecentMFA(mfa auth.MFAChecker, rdb *redis.Client, window time.Duration) func(http.Handler) http.Handler {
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

			rt, err := refreshTokenFromCookie(r)
			if err != nil {
				writeError(w, http.StatusForbidden, "mfa_required")
				return
			}

			sessionHash := hashOpaqueToken(rt)
			if hasRecentMFA(r.Context(), rdb, claims.UserID, sessionHash) {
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

			if err := markRecentMFA(r.Context(), rdb, claims.UserID, sessionHash, window); err != nil {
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
func RequireRecentMFAIfEnabled(mfa auth.MFAChecker, rdb *redis.Client, window time.Duration) func(http.Handler) http.Handler {
	enforced := RequireRecentMFA(mfa, rdb, window)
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

// HasRecentMFACookie reports whether this refresh-token session has an active
// step-up proof in Redis. Returns false on any error or missing data.
func HasRecentMFACookie(ctx context.Context, rdb *redis.Client, userID, refreshToken string) bool {
	if rdb == nil || userID == "" || refreshToken == "" {
		return false
	}
	return hasRecentMFA(ctx, rdb, userID, hashOpaqueToken(refreshToken))
}

// MarkRecentMFACookie marks the current refresh-token session as recently MFA-verified.
func MarkRecentMFACookie(ctx context.Context, rdb *redis.Client, userID, refreshToken string, window time.Duration) error {
	if rdb == nil {
		return errors.New("redis_not_configured")
	}
	if userID == "" || refreshToken == "" {
		return errors.New("missing_mfa_marker_fields")
	}
	if window <= 0 {
		window = defaultStepUpMFAWindow
	}
	return markRecentMFA(ctx, rdb, userID, hashOpaqueToken(refreshToken), window)
}

func markRecentMFA(ctx context.Context, rdb *redis.Client, userID, sessionHash string, window time.Duration) error {
	return auth.MarkRecentMFA(ctx, rdb, userID, sessionHash, window)
}

func hasRecentMFA(ctx context.Context, rdb *redis.Client, userID, sessionHash string) bool {
	exists, err := rdb.Exists(ctx, auth.RecentMFAKey(userID, sessionHash)).Result()
	return err == nil && exists > 0
}

func hashOpaqueToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func refreshTokenFromCookie(r *http.Request) (string, error) {
	c, err := r.Cookie("refresh_token")
	if err != nil || c.Value == "" {
		return "", errors.New("missing_refresh_cookie")
	}
	return c.Value, nil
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

func (f *stepUpFactors) Setup(ctx context.Context, userID, email, currentCode string) (string, string, []string, error) {
	if f.totp == nil {
		return "", "", nil, errTOTPDisabled
	}
	return f.totp.Setup(ctx, userID, email, currentCode)
}

func (f *stepUpFactors) VerifyAndEnable(ctx context.Context, userID, code, candidate string) error {
	if f.totp == nil {
		return errTOTPDisabled
	}
	return f.totp.VerifyAndEnable(ctx, userID, code, candidate)
}
