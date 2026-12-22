package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zerotrust/backend/internal/auth"
	"github.com/zerotrust/backend/internal/user"
	"github.com/zerotrust/backend/pkg/geoip"
)

var ErrNotFound = errors.New("session_not_found")

// defaultIdleTimeoutSeconds matches the default of both idle timeout settings.
const defaultIdleTimeoutSeconds = 300

const tokenReuseGraceSQL = "5 seconds"

type geoIPService interface {
	Lookup(ip string) (*geoip.Location, error)
}

// oidcRefreshRevoker is satisfied by oidc.RefreshTokenStore. Wired in main so
// that RevokeAllForUser also invalidates the user's OIDC refresh tokens (#82).
type oidcRefreshRevoker interface {
	RevokeAllForUser(ctx context.Context, userID string) error
}

type Repository struct {
	db    *pgxpool.Pool
	hub   *EventHub
	geoip geoIPService
	oidc  oidcRefreshRevoker

	settings SettingReader
}

func NewRepository(db *pgxpool.Pool, hub *EventHub) *Repository {
	return &Repository{db: db, hub: hub}
}

func (r *Repository) SetGeoIP(g geoIPService) {
	r.geoip = g
}

// SetOIDCRefreshRevoker registers the OIDC refresh-token store that
// RevokeAllForUser should also clear.
func (r *Repository) SetOIDCRefreshRevoker(v oidcRefreshRevoker) {
	r.oidc = v
}

// SettingReader reads the configured idle timeouts.
type SettingReader interface {
	GetInt(ctx context.Context, key string, defaultVal int) int
}

// SetSettings registers the settings that decide how long a session without
// activity still counts as active.
func (r *Repository) SetSettings(s SettingReader) {
	r.settings = s
}

// activeWindow is the longest idle time any session may have, as a PostgreSQL
// interval. The refresh enforces the exact timeout per role; the queries here
// only must not hide or delete a session that could still be refreshed.
func (r *Repository) activeWindow(ctx context.Context) string {
	seconds := defaultIdleTimeoutSeconds
	if r.settings != nil {
		seconds = max(
			r.settings.GetInt(ctx, "session_idle_timeout_seconds", defaultIdleTimeoutSeconds),
			r.settings.GetInt(ctx, "session_idle_timeout_seconds_admin", defaultIdleTimeoutSeconds),
		)
	}
	if seconds <= 0 {
		seconds = defaultIdleTimeoutSeconds
	}
	return fmt.Sprintf("%d seconds", seconds)
}

// Create stores the session of a finished login and ends the sessions it replaces.
// If the user was signed out everywhere since the login began, it changes nothing
// and returns user.ErrSignedOut.
func (r *Repository) Create(ctx context.Context, s auth.NewSession) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if err := user.HoldGenerationAlone(ctx, tx, s.UserID, s.Generation); err != nil {
		return err
	}
	if s.MaxSessions > 0 {
		if err := endReplacedSessions(ctx, tx, s); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO sessions (user_id, refresh_token_hash, ip_address, user_agent, device_info, expires_at, authenticated_at, login_id, auth_generation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, s.UserID, s.TokenHash, parseAddr(s.IP), s.UserAgent, normalizeDeviceInfo(s.DeviceInfo), s.ExpiresAt, s.AuthenticatedAt, s.LoginID, s.Generation); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	r.hub.Broadcast(s.UserID)
	return nil
}

// endReplacedSessions closes older active sessions from the same device
// fingerprint, and then the least recently active ones that do not fit under the
// limit together with the new session.
func endReplacedSessions(ctx context.Context, tx pgx.Tx, s auth.NewSession) error {
	if _, err := tx.Exec(ctx, `
		UPDATE sessions
		SET is_revoked = true, last_used_at = now(), revoked_reason = 'device_replaced'
		WHERE user_id = $1
		  AND is_revoked = false
		  AND expires_at > now()
		  AND ip_address IS NOT DISTINCT FROM $2
		  AND user_agent = $3
		  AND COALESCE(device_info, '{}'::jsonb) = $4::jsonb
	`, s.UserID, parseAddr(s.IP), s.UserAgent, normalizeDeviceInfo(s.DeviceInfo)); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `
		UPDATE sessions SET is_revoked = true, revoked_reason = 'evicted'
		WHERE user_id = $1
		  AND is_revoked = false
		  AND id NOT IN (
		      SELECT id FROM sessions
		      WHERE user_id = $1 AND is_revoked = false
		      ORDER BY COALESCE(last_used_at, created_at) DESC
		      LIMIT $2
		  )
	`, s.UserID, s.MaxSessions-1)
	return err
}

// IsLive reports whether the refresh token with this hash belongs to the given
// login of the user and that login still has an active session. A token that was
// renewed a moment ago counts too: the browser may have sent the request before
// the answer with the new one arrived.
func (r *Repository) IsLive(ctx context.Context, userID, loginID, refreshTokenHash string) (bool, error) {
	var live bool
	err := r.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM sessions
			WHERE user_id = $1 AND login_id = $2 AND refresh_token_hash = $3
			  AND (is_revoked = false
			       OR (revoked_reason = 'rotation' AND COALESCE(last_used_at, created_at) > now() - $4::interval))
		) AND EXISTS (
			SELECT 1 FROM sessions
			WHERE user_id = $1 AND login_id = $2
			  AND is_revoked = false
			  AND expires_at > now()
			  AND COALESCE(last_used_at, created_at) > now() - $5::interval
		)
	`, userID, loginID, refreshTokenHash, tokenReuseGraceSQL, r.activeWindow(ctx)).Scan(&live)
	return live, err
}

// FindUserIDByHash returns the user ID associated with the token hash if the
// session is valid (not revoked, not expired). Returns ErrNotFound for a
// missing/invalid session and propagates genuine DB errors separately.
func (r *Repository) FindUserIDByHash(ctx context.Context, hash string) (string, error) {
	var userID string
	err := r.db.QueryRow(ctx, `
		SELECT user_id FROM sessions
		WHERE refresh_token_hash = $1
		  AND is_revoked = false
		  AND expires_at > now()
		  AND COALESCE(last_used_at, created_at) > now() - $2::interval
		LIMIT 1
	`, hash, r.activeWindow(ctx)).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	return userID, nil
}

// RotateSession atomically revokes an active session and creates its replacement,
// preventing the replay race where two concurrent refresh requests both succeed.
//
// The row is locked with SELECT … FOR UPDATE for the duration of the transaction.
// The user row is locked before it, in the same order as a sign-out everywhere
// does it: such a sign-out either comes first and the rotation is refused, or it
// waits and then ends the new session as well.
// generate is called inside the transaction with the stored session; it must
// return the new token hash, IP, user-agent and device info to store. Everything
// else is taken over from the old session.
// If generate returns an error, or any DB step fails, the transaction is rolled
// back and the old session remains valid.
func (r *Repository) RotateSession(
	ctx context.Context,
	oldHash string,
	generate func(current auth.StoredSession) (newHash, ip, ua string, deviceInfo map[string]string, err error),
) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	// None of these three ever changes for a session.
	var cur auth.StoredSession
	err = tx.QueryRow(ctx, `
		SELECT user_id, login_id::text, auth_generation FROM sessions WHERE refresh_token_hash = $1
	`, oldHash).Scan(&cur.UserID, &cur.LoginID, &cur.Generation)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if err := user.HoldGeneration(ctx, tx, cur.UserID, cur.Generation); err != nil {
		return err
	}
	err = tx.QueryRow(ctx, `
		SELECT COALESCE(last_used_at, created_at), expires_at, authenticated_at FROM sessions
		WHERE refresh_token_hash = $1
		  AND is_revoked = false
		  AND expires_at > now()
		FOR UPDATE
	`, oldHash).Scan(&cur.LastActiveAt, &cur.ExpiresAt, &cur.AuthenticatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}

	newHash, ip, ua, deviceInfo, err := generate(cur)
	if err != nil {
		return err
	}

	// revoked_reason = 'rotation' marks this row as superseded-by-refresh, the
	// only reason CheckReuse treats a later replay as evidence of theft.
	// (ISSUE_LIST #98)
	if _, err = tx.Exec(ctx, `
		UPDATE sessions SET is_revoked = true, last_used_at = now(), revoked_reason = 'rotation'
		WHERE refresh_token_hash = $1
	`, oldHash); err != nil {
		return err
	}

	// last_used_at = now() marks this as a rotated (confirmed-active) session so
	// the stale-session cleanup can distinguish it from a never-refreshed initial login.
	if _, err = tx.Exec(ctx, `
		INSERT INTO sessions (user_id, refresh_token_hash, ip_address, user_agent, device_info, expires_at, last_used_at, authenticated_at, login_id, auth_generation)
		VALUES ($1, $2, $3, $4, $5, $6, now(), $7, $8, $9)
	`, cur.UserID, newHash, parseAddr(ip), ua, normalizeDeviceInfo(deviceInfo), cur.ExpiresAt, cur.AuthenticatedAt, cur.LoginID, cur.Generation); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

// Revoke signs out the login that the refresh token with this hash belongs to.
func (r *Repository) Revoke(ctx context.Context, hash string) error {
	userID, _, err := r.endLogin(ctx, "logout", `refresh_token_hash = $1`, hash)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	r.hub.Broadcast(userID)
	return nil
}

// endLogin ends the active session of the login that the matching session row
// belongs to. That row may have been replaced by a refresh: the login goes on in
// another one, which must end instead. A refresh that is underway holds the user
// row, so its new session is seen here. Returns ErrNotFound if nothing was active.
func (r *Repository) endLogin(ctx context.Context, reason, match string, args ...any) (userID, loginID string, err error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	err = tx.QueryRow(ctx, `SELECT user_id::text, login_id::text FROM sessions WHERE `+match, args...).Scan(&userID, &loginID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if err := user.HoldAlone(ctx, tx, userID); err != nil {
		return "", "", err
	}
	tag, err := tx.Exec(ctx, `
		UPDATE sessions SET is_revoked = true, last_used_at = now(), revoked_reason = $3
		WHERE user_id = $1 AND login_id = $2 AND is_revoked = false
	`, userID, loginID, reason)
	if err != nil {
		return "", "", err
	}
	if tag.RowsAffected() == 0 {
		return "", "", ErrNotFound
	}
	return userID, loginID, tx.Commit(ctx)
}

// CheckReuse looks up whether the given token hash belongs to a session that
// was previously rotated (is_revoked = true AND revoked_reason = 'rotation').
// If so, it returns the owning userID — the caller should treat this as
// evidence of token theft and revoke all remaining sessions for that user.
// Only rotation-revoked hashes count: a token revoked by explicit logout,
// admin action, or session cleanup was deliberately invalidated, not stolen,
// so replaying it must not force-logout the victim. (ISSUE_LIST #98)
// Very recent rotations are ignored to avoid treating legitimate duplicate
// refresh requests racing with each other as token theft.
func (r *Repository) CheckReuse(ctx context.Context, hash string) (string, error) {
	var userID string
	err := r.db.QueryRow(ctx, `
		SELECT user_id FROM sessions
		WHERE refresh_token_hash = $1
		  AND is_revoked = true
		  AND revoked_reason = 'rotation'
		  AND COALESCE(last_used_at, created_at) <= now() - $2::interval
		LIMIT 1
	`, hash, tokenReuseGraceSQL).Scan(&userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return userID, nil
}

// RevokeAllForUser signs the user out everywhere. The new generation also ends
// what has no session row: access tokens, pending logins and OIDC grants (#82).
// The OIDC refresh revoker, when configured, removes the stored tokens.
func (r *Repository) RevokeAllForUser(ctx context.Context, userID string) error {
	if err := r.revokeGeneration(ctx, userID); err != nil {
		return err
	}
	r.hub.BroadcastRevokedAll(userID)
	if r.oidc != nil {
		return r.oidc.RevokeAllForUser(ctx, userID)
	}
	return nil
}

// revokeGeneration uses two statements on purpose: the second one then also sees
// a session whose creation the first one had to wait for.
func (r *Repository) revokeGeneration(ctx context.Context, userID string) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if _, err := tx.Exec(ctx, `UPDATE users SET auth_generation = auth_generation + 1 WHERE id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		UPDATE sessions SET is_revoked = true, revoked_reason = 'mass_revoke'
		WHERE user_id = $1 AND is_revoked = false
	`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RevokeOtherSessions revokes every active session for userID EXCEPT that of the
// login currentLoginID. Used for "sign out all other devices". If that login has no
// active session any more it changes nothing and returns ErrNotFound: of two
// sessions that sign each other out, one stays.
func (r *Repository) RevokeOtherSessions(ctx context.Context, userID, currentLoginID string) error {
	window := r.activeWindow(ctx)
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := user.HoldAlone(ctx, tx, userID); err != nil {
		return err
	}
	var active bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM sessions
			WHERE user_id = $1 AND login_id = $2
			  AND is_revoked = false
			  AND expires_at > now()
			  AND COALESCE(last_used_at, created_at) > now() - $3::interval
		)
	`, userID, currentLoginID, window).Scan(&active); err != nil {
		return err
	}
	if !active {
		return ErrNotFound
	}
	rows, err := tx.Query(ctx, `
		UPDATE sessions SET is_revoked = true, last_used_at = now(), revoked_reason = 'revoke_others'
		WHERE user_id = $1
		  AND is_revoked = false
		  AND expires_at > now()
		  AND login_id <> $2
		RETURNING login_id::text
	`, userID, currentLoginID)
	if err != nil {
		return err
	}
	ended, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	// Only these: a login that began since then is not among the ended ones.
	if len(ended) > 0 {
		r.hub.BroadcastRevoked(userID, ended...)
	}
	return nil
}

// SessionInfo is the read model for session listing (no token hash exposed).
type SessionInfo struct {
	ID          string            `json:"id"`
	IPAddress   string            `json:"ip_address"`
	UserAgent   string            `json:"user_agent"`
	DeviceInfo  map[string]string `json:"device_info"`
	CreatedAt   time.Time         `json:"created_at"`
	LastUsedAt  *time.Time        `json:"last_used_at"`
	IsCurrent   bool              `json:"is_current"`
	Location    string            `json:"location,omitempty"`
	CountryCode string            `json:"country_code,omitempty"`
}

// ListForUser returns all active sessions for a user.
// currentLoginID is the caller's login; its session has IsCurrent = true.
// Pass "" to skip current-session detection.
func (r *Repository) ListForUser(ctx context.Context, userID, currentLoginID string) ([]SessionInfo, error) {
	rows, err := r.db.Query(ctx, `
		SELECT id::text,
		       COALESCE(host(ip_address), ''),
		       user_agent,
		       COALESCE(device_info, '{}'::jsonb),
		       created_at,
		       last_used_at,
		       (login_id::text = $2) AS is_current
		FROM sessions
		WHERE user_id = $1
		  AND is_revoked = false
		  AND expires_at > now()
		  AND COALESCE(last_used_at, created_at) > now() - $3::interval
		ORDER BY is_current DESC,
		         COALESCE(last_used_at, created_at) DESC
	`, userID, currentLoginID, r.activeWindow(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sessions := make([]SessionInfo, 0)
	for rows.Next() {
		var s SessionInfo
		var lastUsed *time.Time
		var deviceInfo []byte
		if err := rows.Scan(&s.ID, &s.IPAddress, &s.UserAgent, &deviceInfo, &s.CreatedAt, &lastUsed, &s.IsCurrent); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(deviceInfo, &s.DeviceInfo); err != nil {
			s.DeviceInfo = map[string]string{}
		}
		s.LastUsedAt = lastUsed
		if r.geoip != nil && s.IPAddress != "" {
			if loc, err := r.geoip.Lookup(s.IPAddress); err == nil && loc != nil {
				s.CountryCode = loc.CountryCode
				if loc.City != "" && loc.Country != "" {
					s.Location = fmt.Sprintf("%s, %s", loc.City, loc.Country)
				} else if loc.Country != "" {
					s.Location = loc.Country
				}
			}
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func normalizeDeviceInfo(deviceInfo map[string]string) []byte {
	if len(deviceInfo) == 0 {
		return []byte("{}")
	}

	clean := make(map[string]string, len(deviceInfo))
	for key, value := range deviceInfo {
		if key == "" || len(key) > 40 || len(value) > 80 {
			continue
		}
		clean[key] = value
	}
	if len(clean) == 0 {
		return []byte("{}")
	}

	b, err := json.Marshal(clean)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// RevokeByID revokes a specific session owned by userID, also when it was
// refreshed since the caller listed it. Returns ErrNotFound if the session does
// not exist, has already ended, or belongs to a different user.
func (r *Repository) RevokeByID(ctx context.Context, id, userID string) error {
	_, loginID, err := r.endLogin(ctx, "revoke_by_id", `id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return err
	}
	r.hub.BroadcastRevoked(userID, loginID)
	r.hub.Broadcast(userID)
	return nil
}

// staleInitialCutoffSQL is the time window after which a session whose access
// token was never refreshed is considered stale and will be force-revoked.
// AccessTTL = 1 min; frontend refreshes at 80% (~48 s); 90 s gives a generous
// buffer for slow clients while still catching abandoned/bot logins quickly.
const staleInitialCutoffSQL = "90 seconds"

// RevokeStaleInitialSessions finds sessions that were created more than
// staleInitialCutoffSQL ago and whose last_used_at is still NULL — meaning the
// access token was never refreshed. These are abandoned logins (e.g. the browser
// tab closed immediately, or a credential-stuffing bot that never followed up).
// For each revoked session BroadcastRevoked is called so any still-open SSE
// connection is notified; other sessions for the same user see a "change" event
// (via the SSE handler fall-through) and can update their session list.
// It spans users, so it cannot take turns with their other changes. Instead it
// never waits: a session that is locked right now is left to the next run.
func (r *Repository) RevokeStaleInitialSessions(ctx context.Context) (int64, error) {
	rows, err := r.db.Query(ctx, `
		WITH stale AS MATERIALIZED (
			SELECT id FROM sessions
			WHERE is_revoked = false
			  AND expires_at > now()
			  AND last_used_at IS NULL
			  AND created_at < now() - $1::interval
			  AND created_at > now() - interval '10 minutes'
			FOR UPDATE SKIP LOCKED
		)
		UPDATE sessions SET is_revoked = true, last_used_at = now(), revoked_reason = 'stale_initial'
		WHERE id IN (SELECT id FROM stale)
		RETURNING user_id, login_id::text
	`, staleInitialCutoffSQL)
	if err != nil {
		return 0, err
	}
	defer rows.Close()

	var count int64
	for rows.Next() {
		var userID, loginID string
		if err := rows.Scan(&userID, &loginID); err != nil {
			return count, err
		}
		count++
		// Notify the stale session itself (if SSE still open) and all other
		// sessions for this user (they'll see "change" → refresh list → snackbar).
		r.hub.BroadcastRevoked(userID, loginID)
	}
	return count, rows.Err()
}

// DeleteExpired removes all expired and revoked sessions. Run periodically: like
// RevokeStaleInitialSessions it leaves locked sessions to the next run. A session
// that was refreshed a moment ago stays as well: requests sent before the refresh
// still name it.
func (r *Repository) DeleteExpired(ctx context.Context) (int64, error) {
	tag, err := r.db.Exec(ctx, `
		WITH ended AS MATERIALIZED (
			SELECT id FROM sessions
			WHERE expires_at < now()
			   OR (is_revoked = true
			       AND (revoked_reason IS DISTINCT FROM 'rotation' OR COALESCE(last_used_at, created_at) <= now() - $2::interval))
			   OR COALESCE(last_used_at, created_at) <= now() - $1::interval
			FOR UPDATE SKIP LOCKED
		)
		DELETE FROM sessions WHERE id IN (SELECT id FROM ended)
	`, r.activeWindow(ctx), tokenReuseGraceSQL)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// parseAddr extracts the host from an addr string and converts it to netip.Addr.
// pgx v5 maps *netip.Addr to the PostgreSQL INET type; nil becomes NULL.
func parseAddr(addr string) *netip.Addr {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	return &a
}

// GetActiveSessions fetches active sessions returning a map slice to avoid package cycles.
func (r *Repository) GetActiveSessions(ctx context.Context, userID string) ([]map[string]any, error) {
	rows, err := r.db.Query(ctx, `
		SELECT COALESCE(host(ip_address), ''),
		       user_agent,
		       COALESCE(device_info, '{}'::jsonb),
		       created_at,
		       last_used_at
		FROM sessions
		WHERE user_id = $1
		  AND is_revoked = false
		  AND expires_at > now()
	`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []map[string]any
	for rows.Next() {
		var ip, ua string
		var deviceInfo []byte
		var created time.Time
		var lastUsed *time.Time
		if err := rows.Scan(&ip, &ua, &deviceInfo, &created, &lastUsed); err != nil {
			return nil, err
		}
		list = append(list, map[string]any{
			"ip_address":   ip,
			"user_agent":   ua,
			"device_info":  deviceInfo,
			"created_at":   created,
			"last_used_at": lastUsed,
		})
	}
	return list, rows.Err()
}
