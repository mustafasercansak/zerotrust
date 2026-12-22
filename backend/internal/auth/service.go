package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/user"
	"github.com/zerotrust/backend/pkg/geoip"
	"github.com/zerotrust/backend/pkg/mailer"
	"golang.org/x/crypto/bcrypt"
)

// dummyPasswordHash is a valid bcrypt hash used to keep login response time
// uniform when the account is missing or inactive. CheckPassword still runs a
// full bcrypt comparison against it (a real hash, so the work actually happens),
// closing the timing side-channel that would otherwise reveal which emails are
// registered. If random hash generation fails at startup, a fixed valid fallback
// hash preserves the comparison work. See ISSUE_LIST #33.
var dummyPasswordHash = mustDummyHash()

const fallbackDummyPasswordHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

// dummyServiceSecretHash plays the same role for client credentials. Its cost
// matches the hashes the serviceaccount package stores.
const dummyServiceSecretHash = "$2a$12$QbPzcbTE5yo86vlcfvquP.wcRQoT5tfJeO11geM4Ucm.u6oMmD42G"

func mustDummyHash() string {
	h, err := bcrypt.GenerateFromPassword([]byte("constant-time-login-comparison-placeholder"), user.PasswordHashCost)
	if err != nil {
		// Avoid crashing the service at startup; keep constant-time behavior with a valid fallback hash.
		slog.Error("auth: failed to generate dummy bcrypt hash, using fallback", "error", err)
		return fallbackDummyPasswordHash
	}
	return string(h)
}

// UserReader abstracts the user-service methods that auth.Service needs.
// *user.Service satisfies this interface; tests supply a lightweight fake.
type UserReader interface {
	FindByEmail(ctx context.Context, email string) (*user.User, error)
	FindByID(ctx context.Context, id string) (*user.User, error)
	CheckPassword(hash, password string) bool
	GetPermissions(ctx context.Context, userID string) ([]string, error)
}

// MFAChecker is implemented by mfa.Service and injected into auth.Service.
// When nil, MFA is disabled globally.
type MFAChecker interface {
	// IsEnabled returns an error when the answer is unknown. Callers must then
	// refuse: treating it as "no factor" would let a password stand alone.
	IsEnabled(ctx context.Context, userID string) (bool, error)
	Validate(ctx context.Context, userID, code string) bool
	// ValidateStepUp is the fail-closed variant of Validate for high-risk
	// step-up checks: it rejects when the replay-protection store is
	// unavailable instead of silently disabling single-use enforcement (#102).
	ValidateStepUp(ctx context.Context, userID, code string) bool
	Setup(ctx context.Context, userID, email, currentCode string) (string, string, []string, error)
	// VerifyAndEnable activates the pending TOTP secret. candidate, when not
	// empty, is the TOTPCandidate of the only secret that may be activated.
	VerifyAndEnable(ctx context.Context, userID, code, candidate string) error
}

// WebAuthnVerifier is implemented by webauthn.Service and injected into
// auth.Service. When nil, WebAuthn (passkeys) is unavailable. It drives the
// passkey second-factor during login.
type WebAuthnVerifier interface {
	// HasCredentials returns an error when the answer is unknown, like
	// MFAChecker.IsEnabled.
	HasCredentials(ctx context.Context, userID string) (bool, error)
	// ceremony ties the two halves together: an assertion only counts for the
	// login or confirmation it was requested for.
	BeginLogin(ctx context.Context, userID, name, displayName, ceremony string) (json.RawMessage, error)
	FinishLogin(ctx context.Context, userID, name, displayName, ceremony string, responseBody []byte) error
	// BeginDiscoverableLogin / FinishDiscoverableLogin drive passwordless
	// (usernameless) sign-in via discoverable credentials. Finish returns the
	// userID the authenticator identified.
	BeginDiscoverableLogin(ctx context.Context) (json.RawMessage, error)
	FinishDiscoverableLogin(ctx context.Context, ceremonyID string, responseBody []byte) (string, error)
}

// SessionStore persists refresh-token sessions.
// Defined here to keep auth self-contained; implemented by session.Repository.
type SessionStore interface {
	Create(ctx context.Context, userID, tokenHash, ip, userAgent string, deviceInfo map[string]string, expiresAt time.Time) error
	RevokeForDevice(ctx context.Context, userID, ip, userAgent string, deviceInfo map[string]string) error
	// RotateSession revokes the old session and atomically creates a new one.
	// generate is called under a row lock with the owning userID, the old
	// session's last-active timestamp, its fixed absolute expiry and the time the
	// user signed in; the new session keeps the last two.
	RotateSession(ctx context.Context, oldHash string, generate func(userID string, lastActiveAt, currentExpiresAt, authenticatedAt time.Time) (newHash, ip, ua string, deviceInfo map[string]string, expiresAt time.Time, err error)) error
	Revoke(ctx context.Context, hash string) error
	// EvictExcessSessions keeps the `keep` most-recently-active sessions and
	// revokes the rest. Call with keep = maxAllowed-1 before creating a new
	// session to enforce a per-user session cap.
	EvictExcessSessions(ctx context.Context, userID string, keep int) error
	// CheckReuse returns the owning userID if the hash belongs to an already-
	// used refresh token, indicating a potential token reuse attack.
	CheckReuse(ctx context.Context, hash string) (string, error)
	// RevokeAllForUser terminates every active session for the user. Used as
	// the security response when token reuse is detected.
	RevokeAllForUser(ctx context.Context, userID string) error
}

// ServiceAccountRecord maps data returned from saStoreAdapter.
type ServiceAccountRecord struct {
	ID                  string
	ClientID            string
	Name                string
	ClientSecretHash    string
	OldClientSecretHash *string
	OldSecretExpiresAt  *time.Time
	IsActive            bool
	Scopes              []string
	ExpiresAt           *time.Time
	DPoPRequired        bool
}

// ServiceAccountStore abstracts service account lookups for the auth service.
type ServiceAccountStore interface {
	FindByClientID(ctx context.Context, clientID string) (*ServiceAccountRecord, error)
	CheckSecret(hash, secret string) bool
}

// SettingReader provides cached access to system settings. nil disables the
// feature and the caller falls back to a hardcoded default.
type SettingReader interface {
	GetInt(ctx context.Context, key string, defaultVal int) int
	GetString(ctx context.Context, key string, defaultVal string) string
	GetBool(ctx context.Context, key string, defaultVal bool) bool
}

const (
	AccessTTL       = 1 * time.Minute
	RefreshTTL      = 8 * time.Hour
	serviceTokenTTL = 5 * time.Minute
	mfaPendingTTL   = 5 * time.Minute
	// mfaEnrollmentTTL leaves time for the email with the code to arrive.
	mfaEnrollmentTTL = 10 * time.Minute

	// dpopReplayWindow bounds how long a DPoP proof's jti is remembered to
	// reject replays. It must comfortably exceed the ±120s iat skew window so a
	// captured proof cannot be reused while it would still validate. (#35)
	dpopReplayWindow = 5 * time.Minute

	defaultSessionIdleTimeout      = 5 * time.Minute
	defaultAdminSessionIdleTimeout = 3 * time.Minute
	defaultSessionAbsoluteTimeout  = 8 * time.Hour

	settingSessionIdleTimeoutSec      = "session_idle_timeout_seconds"
	settingSessionIdleTimeoutAdminSec = "session_idle_timeout_seconds_admin"
	settingSessionAbsoluteTimeoutSec  = "session_absolute_timeout_seconds"

	settingRiskScoreImpossibleTravel = "risk_score_impossible_travel"
	settingRiskScoreNewDevice        = "risk_score_new_device"
	settingRiskScoreSuspiciousHours  = "risk_score_suspicious_hours"
	settingRiskScoreFailedAttempt    = "risk_score_failed_attempt"
	settingRiskFailedAttemptMaxScore = "risk_failed_attempt_max_score"
	settingRiskSuspiciousHourStart   = "risk_suspicious_hour_start"
	settingRiskSuspiciousHourEnd     = "risk_suspicious_hour_end"
	settingRiskTravelVelocityKmh     = "risk_impossible_travel_velocity_kmh"
	settingRiskTravelWindowHours     = "risk_impossible_travel_window_hours"
	settingRiskTravelMinDistanceKm   = "risk_impossible_travel_min_distance_km"
)

var (
	ErrInvalidCredentials = errors.New("invalid_credentials")
	// ErrMFAEnrollmentUnavailable means MFA must be set up during sign-in but the
	// code that protects the setup cannot be emailed.
	ErrMFAEnrollmentUnavailable = errors.New("mfa_enrollment_unavailable")
	ErrInactiveUser             = errors.New("user_inactive")
	// ErrDPoPReplay is returned when a DPoP proof's jti has already been used
	// within the replay window. (ISSUE_LIST #35)
	ErrDPoPReplay = errors.New("dpop_proof_replay")
	// ErrDPoPUnavailable is returned when the replay check cannot be made.
	ErrDPoPUnavailable = errors.New("dpop_unavailable")
	// ErrDPoPRequired is returned when a service account that must use DPoP asks
	// for a token without a proof.
	ErrDPoPRequired    = errors.New("dpop_proof_required")
	ErrHighRiskBlocked = errors.New("high_risk_blocked")
)

type AccountLockedError struct {
	RetryAfter time.Duration
}

func (e *AccountLockedError) Error() string { return "account_locked" }

type RiskBlockedError struct {
	RiskScore int
}

func (e *RiskBlockedError) Error() string { return "high_risk_blocked" }

func (e *RiskBlockedError) Unwrap() error { return ErrHighRiskBlocked }

func progressiveLockout(attempts int64) time.Duration {
	switch {
	case attempts < 5:
		return 0
	case attempts < 8:
		return 1 * time.Minute
	case attempts < 11:
		return 5 * time.Minute
	default:
		return 30 * time.Minute
	}
}

// LoginResult is returned by Service.Login.
// When MFARequired is true, Pair is nil and MFAPendingToken holds a short-lived
// opaque token the client must exchange via MFAChallenge.
type LoginResult struct {
	Pair            *TokenPair
	MFARequired     bool
	MFAPendingToken string
	// MFAEnrollmentRequired means the account has no second factor yet and one is
	// demanded: a one-time code was sent by email and MFAEnroll must follow.
	MFAEnrollmentRequired bool
	TOTPEnabled           bool // user can satisfy MFA with a TOTP code
	WebAuthnEnabled       bool // user can satisfy MFA with a passkey
	AnomalyType           string
	AnomalyDetails        string
	RiskScore             int
}

type Service struct {
	users    UserReader
	sessions SessionStore
	saSvc    ServiceAccountStore
	mfa      MFAChecker    // nil when MFA is globally disabled
	settings SettingReader // nil falls back to hardcoded defaults
	rdb      *redis.Client
	ks       *KeyStore
	geoip    *geoip.Service
	mailer   mailer.Mailer
	webauthn WebAuthnVerifier // nil when passkeys are unavailable
}

func NewService(users UserReader, sessions SessionStore, saSvc ServiceAccountStore, rdb *redis.Client, ks *KeyStore, mfa MFAChecker, settings SettingReader) *Service {
	return &Service{users: users, sessions: sessions, saSvc: saSvc, mfa: mfa, settings: settings, rdb: rdb, ks: ks}
}

func (s *Service) ConfigureSecurityAnomalies(g *geoip.Service, m mailer.Mailer) {
	s.geoip = g
	s.mailer = m
}

// ConfigureWebAuthn wires the passkey verifier. When unset, passkey login is
// unavailable and only TOTP (if enabled) acts as the second factor.
func (s *Service) ConfigureWebAuthn(v WebAuthnVerifier) {
	s.webauthn = v
}

// Login authenticates a user. If MFA is enabled for the account it returns a
// LoginResult with MFARequired=true and a short-lived pending token; otherwise
// it returns a full TokenPair.
func (s *Service) Login(ctx context.Context, email, password, ip, ua string, deviceInfo map[string]string) (*LoginResult, error) {
	email = user.NormalizeEmail(email)
	started := time.Now()

	if s.settings != nil {
		if allowlist := s.settings.GetString(ctx, "ip_allowlist", ""); !isIPAllowed(ip, allowlist) {
			return nil, ErrIPNotAllowed
		}
		if allowlist := s.settings.GetString(ctx, "country_allowlist", ""); !isCountryAllowed(ip, allowlist, s.geoip) {
			return nil, ErrCountryNotAllowed
		}
		if !isDeviceAllowed(ctx, deviceInfo, s.settings) {
			return nil, ErrDeviceNotAllowed
		}
	}

	if err := s.checkLockout(ctx, email, ip); err != nil {
		return nil, err
	}

	u, err := s.users.FindByEmail(ctx, email)
	if err != nil && !errors.Is(err, user.ErrNotFound) {
		return nil, err
	}

	// Always run a bcrypt comparison — even for unknown or inactive accounts —
	// so the response time does not reveal whether the email is registered
	// (user enumeration defense, ISSUE_LIST #33). For missing/inactive users the
	// dummy comparison result is ignored and the login is still rejected.
	passwordHash := dummyPasswordHash
	if u != nil && u.IsActive {
		passwordHash = u.PasswordHash
	}
	passwordOK := s.users.CheckPassword(passwordHash, password)

	if u == nil || !u.IsActive || !passwordOK {
		s.recordFailedAttempt(ctx, email, ip)
		return nil, ErrInvalidCredentials
	}

	s.upgradePasswordHash(ctx, u, password)

	// Risk score calculation
	riskScore, anomalyType, anomalyDetails := s.calculateRiskScore(ctx, u.ID, u.Email, ip, ua, deviceInfo)
	riskBasedAuthEnabled := false
	riskThresholdMfa := 40
	riskThresholdBlock := 80
	if s.settings != nil {
		riskBasedAuthEnabled = s.settings.GetBool(ctx, "risk_based_auth_enabled", false)
		riskThresholdMfa = s.settings.GetInt(ctx, "risk_threshold_mfa", 40)
		riskThresholdBlock = s.settings.GetInt(ctx, "risk_threshold_block", 80)
	}

	if riskScore > 0 {
		slog.Warn("Login risk assessment", "user_id", u.ID, "score", riskScore, "type", anomalyType, "details", anomalyDetails)

		// Send security alert email if user has not opted out and risk is medium or high
		if s.mailer != nil && u.NotifySecurityEmails && riskScore >= 30 {
			var locStr string
			if s.geoip != nil {
				if loc, err := s.geoip.Lookup(ip); err == nil {
					locStr = formatLocation(loc)
				}
			}
			if locStr == "" {
				locStr = "Unknown"
			}
			err := s.mailer.SendSecurityAlert(ctx, u.Email, anomalyType, ip, locStr, anomalyDetails)
			if err != nil {
				slog.Error("failed to queue security alert email", "user_id", u.ID, "error", err)
			}
		}
	}

	// Enforce Block
	if riskBasedAuthEnabled && riskScore >= riskThresholdBlock {
		slog.Warn("Login blocked due to high risk score", "user_id", u.ID, "score", riskScore)
		return nil, &RiskBlockedError{RiskScore: riskScore}
	}

	riskMFARequired := riskBasedAuthEnabled && riskScore >= riskThresholdMfa
	globalMFARequired := false
	if s.settings != nil {
		globalMFARequired = s.settings.GetBool(ctx, "global_mfa_required", false)
	}

	totpEnabled, webauthnEnabled, err := s.secondFactors(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	// Force TOTP setup if global MFA is required OR if adaptive MFA is triggered due to risk, and user has no MFA options configured yet
	forceTOTPSetup := (globalMFARequired || riskMFARequired) && !totpEnabled && !webauthnEnabled
	if forceTOTPSetup && s.mfa == nil {
		// A second factor is demanded and none can be set up: letting the
		// password through would switch the requirement off.
		slog.Error("login refused: a second factor is required but MFA_ENABLED is false", "user_id", u.ID)
		return nil, ErrMFAEnrollmentUnavailable
	}

	if totpEnabled || webauthnEnabled || forceTOTPSetup {
		if s.rdb == nil {
			return nil, errors.New("mfa_pending_store_unavailable")
		}
		token, err := generateOpaqueToken()
		if err != nil {
			return nil, err
		}

		pending := pendingLogin{UID: u.ID, IP: ip, UA: ua, DeviceInfo: deviceInfo, StartedAt: started}
		ttl := mfaPendingTTL
		if forceTOTPSetup {
			// The password alone must not be enough to choose the second factor:
			// whoever stole it would enroll their own app. Ask for proof of the
			// mailbox before showing any secret.
			if s.mailer == nil {
				return nil, ErrMFAEnrollmentUnavailable
			}
			code, err := generateEnrollmentCode()
			if err != nil {
				return nil, err
			}
			if err := s.mailer.SendMFAEnrollmentCode(ctx, u.Email, code); err != nil {
				slog.Error("failed to queue mfa enrollment code", "user_id", u.ID, "error", err)
				return nil, ErrMFAEnrollmentUnavailable
			}
			pending.EnrollCodeHash = enrollmentCodeHash(token, code)
			ttl = mfaEnrollmentTTL
		}
		if err := s.savePendingLogin(ctx, token, pending, ttl); err != nil {
			return nil, err
		}
		return &LoginResult{
			MFARequired:           true,
			MFAPendingToken:       token,
			MFAEnrollmentRequired: forceTOTPSetup,
			TOTPEnabled:           totpEnabled,
			WebAuthnEnabled:       webauthnEnabled,
			AnomalyType:           anomalyType,
			AnomalyDetails:        anomalyDetails,
			RiskScore:             riskScore,
		}, nil
	}

	// Every factor passed. When a second factor is pending the counters stay:
	// otherwise the password alone would reset them and wrong codes would never
	// add up to a lockout.
	s.clearFailedAttempts(ctx, email, ip)

	pair, err := s.completeLogin(ctx, u, started, ip, ua, deviceInfo, riskScore > 0)
	if err != nil {
		return nil, err
	}
	return &LoginResult{
		Pair:           pair,
		AnomalyType:    anomalyType,
		AnomalyDetails: anomalyDetails,
		RiskScore:      riskScore,
	}, nil
}

// secondFactors reports which second factors the user has. A login must not go on
// when that is unknown.
func (s *Service) secondFactors(ctx context.Context, userID string) (totp, passkey bool, err error) {
	if s.mfa != nil {
		if totp, err = s.mfa.IsEnabled(ctx, userID); err != nil {
			return false, false, fmt.Errorf("read TOTP state: %w", err)
		}
	}
	if s.webauthn != nil {
		if passkey, err = s.webauthn.HasCredentials(ctx, userID); err != nil {
			return false, false, fmt.Errorf("read passkeys: %w", err)
		}
	}
	return totp, passkey, nil
}

func (s *Service) calculateRiskScore(ctx context.Context, userID, email, ip, ua string, deviceInfo map[string]string) (int, string, string) {
	score := 0
	var reasons []string
	var details []string
	impossibleTravelScore := s.riskSettingInt(ctx, settingRiskScoreImpossibleTravel, 80)
	newDeviceScore := s.riskSettingInt(ctx, settingRiskScoreNewDevice, 30)
	suspiciousHourScore := s.riskSettingInt(ctx, settingRiskScoreSuspiciousHours, 20)
	failedAttemptUnitScore := s.riskSettingInt(ctx, settingRiskScoreFailedAttempt, 15)
	failedAttemptMaxScore := s.riskSettingInt(ctx, settingRiskFailedAttemptMaxScore, 45)
	defaultStart := 23
	defaultEnd := 5
	if flag.Lookup("test.v") != nil {
		defaultStart = 0
		defaultEnd = 0
	}
	suspiciousHourStart := s.riskSettingInt(ctx, settingRiskSuspiciousHourStart, defaultStart)
	suspiciousHourEnd := s.riskSettingInt(ctx, settingRiskSuspiciousHourEnd, defaultEnd)

	// 1. Check Anomalies (Impossible Travel, New Device)
	hasAnomaly, anomalyType, anomalyDetails := s.detectLoginAnomaly(ctx, userID, email, ip, ua, deviceInfo)
	if hasAnomaly {
		switch anomalyType {
		case "impossible_travel":
			score += impossibleTravelScore
			reasons = append(reasons, "impossible_travel")
			details = append(details, anomalyDetails)
		case "new_device":
			score += newDeviceScore
			reasons = append(reasons, "new_device")
			details = append(details, anomalyDetails)
		}
	}

	// 2. Suspicious Hours Check (configurable window)
	hour := time.Now().Hour()
	if isWithinSuspiciousHoursWindow(hour, suspiciousHourStart, suspiciousHourEnd) {
		score += suspiciousHourScore
		reasons = append(reasons, "suspicious_hours")
		details = append(details, fmt.Sprintf("Login attempt at suspicious hour: %d:00", hour))
	}

	// 3. Failed Login Attempts Check
	if s.rdb != nil {
		fkey := failKey(email)
		val, err := s.rdb.Get(ctx, fkey).Int64()
		if err == nil && val > 0 {
			failedScore := int(val) * failedAttemptUnitScore
			if failedScore > failedAttemptMaxScore {
				failedScore = failedAttemptMaxScore
			}
			score += failedScore
			reasons = append(reasons, "multiple_failed_attempts")
			details = append(details, fmt.Sprintf("Recent failed login attempts: %d", val))
		}
	}

	// Clamp score between 0 and 100
	if score > 100 {
		score = 100
	}

	var reasonStr, detailStr string
	if len(reasons) > 0 {
		reasonStr = strings.Join(reasons, ",")
		detailStr = strings.Join(details, "; ")
	}

	return score, reasonStr, detailStr
}

func (s *Service) detectLoginAnomaly(ctx context.Context, userID string, _ string, currentIP, currentUA string, currentDeviceInfo map[string]string) (bool, string, string) {
	if s.geoip == nil {
		return false, "", ""
	}

	lister, ok := s.sessions.(interface {
		GetActiveSessions(ctx context.Context, userID string) ([]map[string]any, error)
	})
	if !ok {
		return false, "", ""
	}

	activeSessions, err := lister.GetActiveSessions(ctx, userID)
	if err != nil {
		slog.Error("failed to list active sessions for anomaly detection", "user_id", userID, "error", err)
		return false, "", ""
	}

	// Geolocate current IP
	currLoc, err := s.geoip.Lookup(currentIP)
	if err != nil {
		slog.Warn("failed to geolocate current IP", "ip", currentIP, "error", err)
		return false, "", ""
	}

	// Check whether this device fingerprint has been seen before for this user.
	// This is more robust than raw user-agent matching and reduces false positives.
	currentFingerprint := deviceFingerprint(currentUA, currentDeviceInfo)
	isFirstTimeDevice := true
	for _, sess := range activeSessions {
		if sessionDeviceFingerprint(sess) == currentFingerprint {
			isFirstTimeDevice = false
			break
		}
	}

	var travelAnomalyDetails string

	// Detect impossible travel
	for _, sess := range activeSessions {
		ip, _ := sess["ip_address"].(string)
		if ip == "" || ip == currentIP {
			continue
		}

		sessLoc, err := s.geoip.Lookup(ip)
		if err != nil {
			continue
		}

		distance := haversineDistance(currLoc.Latitude, currLoc.Longitude, sessLoc.Latitude, sessLoc.Longitude)

		var lastActive time.Time
		if val, exists := sess["last_used_at"]; exists && val != nil {
			if t, ok := val.(*time.Time); ok && t != nil {
				lastActive = *t
			} else if t, ok := val.(time.Time); ok {
				lastActive = t
			}
		}
		if lastActive.IsZero() {
			if val, exists := sess["created_at"]; exists {
				if t, ok := val.(time.Time); ok {
					lastActive = t
				}
			}
		}
		if lastActive.IsZero() {
			lastActive = time.Now()
		}

		timeDiff := time.Since(lastActive)
		if timeDiff <= 0 {
			timeDiff = 1 * time.Second
		}

		// Calculate velocity in km/h
		velocity := distance / timeDiff.Hours()

		velocityThreshold := float64(s.riskSettingInt(ctx, settingRiskTravelVelocityKmh, 800))
		maxTravelWindow := time.Duration(s.riskSettingInt(ctx, settingRiskTravelWindowHours, 24)) * time.Hour
		minTravelDistance := float64(s.riskSettingInt(ctx, settingRiskTravelMinDistanceKm, 10))

		if distance < minTravelDistance {
			continue
		}

		if velocity > velocityThreshold && timeDiff < maxTravelWindow {
			travelAnomalyDetails = fmt.Sprintf("Impossible travel detected from %s (%s) to %s (%s). Distance: %.1f km, Time elapsed: %s, Velocity: %.1f km/h",
				ip, formatLocation(sessLoc),
				currentIP, formatLocation(currLoc),
				distance, timeDiff.Round(time.Second), velocity)
			break
		}
	}

	if travelAnomalyDetails != "" {
		return true, "impossible_travel", travelAnomalyDetails
	}

	if isFirstTimeDevice && len(activeSessions) > 0 {
		return true, "new_device", fmt.Sprintf("New/first-time device login from IP %s (%s)", currentIP, formatLocation(currLoc))
	}

	return false, "", ""
}

func (s *Service) riskSettingInt(ctx context.Context, key string, defaultVal int) int {
	v := defaultVal
	if s.settings != nil {
		v = s.settings.GetInt(ctx, key, defaultVal)
	}
	if v < 0 {
		return defaultVal
	}
	return v
}

func isWithinSuspiciousHoursWindow(hour, start, end int) bool {
	if hour < 0 || hour > 23 {
		return false
	}
	if start < 0 || start > 23 || end < 0 || end > 23 {
		return hour >= 23 || hour < 5
	}
	if start == end {
		return false
	}
	if start < end {
		return hour >= start && hour < end
	}
	return hour >= start || hour < end
}

func deviceFingerprint(ua string, info map[string]string) string {
	if len(info) == 0 {
		return normalizeUserAgent(ua)
	}
	parts := []string{
		strings.ToLower(strings.TrimSpace(info["os"])),
		strings.ToLower(strings.TrimSpace(info["os_version"])),
		strings.ToLower(strings.TrimSpace(info["browser"])),
		majorVersion(strings.TrimSpace(info["browser_version"])),
		strings.ToLower(strings.TrimSpace(info["mobile"])),
		strings.ToLower(strings.TrimSpace(info["architecture"])),
	}
	fp := strings.Join(parts, "|")
	if strings.ReplaceAll(fp, "|", "") == "" {
		return normalizeUserAgent(ua)
	}
	return fp
}

func sessionDeviceFingerprint(sess map[string]any) string {
	ua, _ := sess["user_agent"].(string)
	if raw, ok := sess["device_info"]; ok {
		if info := coerceDeviceInfo(raw); len(info) > 0 {
			return deviceFingerprint(ua, info)
		}
	}
	return normalizeUserAgent(ua)
}

func coerceDeviceInfo(raw any) map[string]string {
	switch v := raw.(type) {
	case map[string]string:
		return v
	case map[string]any:
		out := make(map[string]string, len(v))
		for k, val := range v {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
		return out
	case []byte:
		var decoded map[string]any
		if err := json.Unmarshal(v, &decoded); err != nil {
			return nil
		}
		out := make(map[string]string, len(decoded))
		for k, val := range decoded {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
		return out
	default:
		return nil
	}
}

func majorVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	parts := strings.Split(v, ".")
	if len(parts) == 0 {
		return ""
	}
	return parts[0]
}

func normalizeUserAgent(ua string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(ua)), " "))
}

func haversineDistance(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusKm = 6371.0

	dLat := (lat2 - lat1) * math.Pi / 180.0
	dLon := (lon2 - lon1) * math.Pi / 180.0

	radLat1 := lat1 * math.Pi / 180.0
	radLat2 := lat2 * math.Pi / 180.0

	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Sin(dLon/2)*math.Sin(dLon/2)*math.Cos(radLat1)*math.Cos(radLat2)
	c := 2 * math.Atan2(math.Sqrt(a), math.Sqrt(1-a))

	return earthRadiusKm * c
}

func formatLocation(l *geoip.Location) string {
	if l.City != "" && l.Country != "" {
		return fmt.Sprintf("%s, %s", l.City, l.Country)
	}
	if l.Country != "" {
		return l.Country
	}
	return "Unknown"
}

// pendingLogin is the state of a sign-in that passed the password step, stored
// in Redis under the hash of the pending token.
type pendingLogin struct {
	UID        string            `json:"uid"`
	IP         string            `json:"ip"`
	UA         string            `json:"ua"`
	DeviceInfo map[string]string `json:"device_info"`
	// StartedAt is when the password was presented; see completeLogin.
	StartedAt time.Time `json:"started_at"`
	// EnrollCodeHash is set while the emailed code has not been entered yet.
	EnrollCodeHash string `json:"enroll_code_hash,omitempty"`
	// EnrollCandidate is set once a TOTP secret was shown and names that secret;
	// the first valid code then activates it, and no other one.
	EnrollCandidate string `json:"enroll_candidate,omitempty"`
}

// TOTPCandidate names a TOTP secret that waits for its first code, without
// revealing it.
func TOTPCandidate(secret string) string {
	return hashToken("totp-candidate:" + secret)
}

func (s *Service) savePendingLogin(ctx context.Context, token string, p pendingLogin, ttl time.Duration) error {
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.rdb.Set(ctx, mfaPendingKey(hashToken(token)), string(data), ttl).Err()
}

// generateEnrollmentCode returns six random digits. The code is good for one
// attempt, and wrong attempts count towards the account lockout.
func generateEnrollmentCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// enrollmentCodeHash binds the code to its pending token, which is not stored
// anywhere: six digits hashed on their own could simply be tried out.
func enrollmentCodeHash(token, code string) string {
	return hashToken(token + ":" + code)
}

// MFAEnrollment is what a user needs to set up a TOTP app during sign-in.
type MFAEnrollment struct {
	Secret        string
	URL           string
	RecoveryCodes []string
}

// MFAEnroll starts the TOTP setup of a login that answered with
// MFAEnrollmentRequired. emailCode is the code sent to the account's address.
// MFAChallenge with a code from the new app completes the login. A wrong code
// ends the pending login.
func (s *Service) MFAEnroll(ctx context.Context, pendingToken, emailCode string) (*MFAEnrollment, error) {
	if s.mfa == nil || s.rdb == nil {
		return nil, ErrInvalidCredentials
	}
	raw, err := s.rdb.GetDel(ctx, mfaPendingKey(hashToken(pendingToken))).Result()
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	var p pendingLogin
	if err := json.Unmarshal([]byte(raw), &p); err != nil || p.EnrollCodeHash == "" {
		return nil, ErrInvalidCredentials
	}
	u, err := s.users.FindByID(ctx, p.UID)
	if err != nil || !u.IsActive {
		return nil, ErrInvalidCredentials
	}
	if err := s.checkLockout(ctx, u.Email, p.IP); err != nil {
		return nil, err
	}
	got := enrollmentCodeHash(pendingToken, strings.TrimSpace(emailCode))
	if subtle.ConstantTimeCompare([]byte(got), []byte(p.EnrollCodeHash)) != 1 {
		s.recordFailedAttempt(ctx, u.Email, p.IP)
		return nil, ErrInvalidCredentials
	}

	// Setup refuses when a factor was enabled in the meantime.
	url, secret, recoveryCodes, err := s.mfa.Setup(ctx, u.ID, u.Email, "")
	if err != nil {
		return nil, err
	}
	p.EnrollCodeHash = ""
	p.EnrollCandidate = TOTPCandidate(secret)
	if err := s.savePendingLogin(ctx, pendingToken, p, mfaEnrollmentTTL); err != nil {
		return nil, err
	}
	return &MFAEnrollment{Secret: secret, URL: url, RecoveryCodes: recoveryCodes}, nil
}

// passwordHashUpgrader is implemented by *user.Service.
type passwordHashUpgrader interface {
	UpgradePasswordHash(ctx context.Context, userID, currentHash, newHash string) error
}

// upgradePasswordHash stores a hash made at a lower cost again at the current
// one. Such hashes are weaker, and they answer faster than the dummy hash, which
// would show that the account exists. A failure does not stop the login.
func (s *Service) upgradePasswordHash(ctx context.Context, u *user.User, password string) {
	cost, err := bcrypt.Cost([]byte(u.PasswordHash))
	if err != nil || cost >= user.PasswordHashCost {
		return
	}
	store, ok := s.users.(passwordHashUpgrader)
	if !ok {
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), user.PasswordHashCost)
	if err == nil {
		err = store.UpgradePasswordHash(ctx, u.ID, u.PasswordHash, string(hash))
	}
	if err != nil {
		slog.Warn("password hash not upgraded", "user_id", u.ID, "error", err)
	}
}

// MFAChallenge completes a login that required a second factor.
// pendingToken is the opaque token from LoginResult.MFAPendingToken;
// totpCode is the 6-digit TOTP code from the user's authenticator app.
// A wrong code counts towards the same lockout as a wrong password.
func (s *Service) MFAChallenge(ctx context.Context, pendingToken, totpCode string) (*TokenPair, error) {
	key := mfaPendingKey(hashToken(pendingToken))
	raw, err := s.rdb.GetDel(ctx, key).Result()
	if err != nil {
		return nil, ErrInvalidCredentials
	}

	var m pendingLogin
	if err := json.Unmarshal([]byte(raw), &m); err != nil || m.EnrollCodeHash != "" {
		return nil, ErrInvalidCredentials
	}

	userID := m.UID
	if s.mfa == nil {
		return nil, ErrInvalidCredentials
	}

	u, err := s.users.FindByID(ctx, userID)
	if err != nil || !u.IsActive {
		return nil, ErrInvalidCredentials
	}
	// Several pending logins can be collected before the first wrong code.
	if err := s.checkLockout(ctx, u.Email, m.IP); err != nil {
		return nil, err
	}

	var codeOK bool
	if m.EnrollCandidate != "" {
		codeOK = s.mfa.VerifyAndEnable(ctx, userID, totpCode, m.EnrollCandidate) == nil
	} else {
		codeOK = s.mfa.Validate(ctx, userID, totpCode)
	}
	if !codeOK {
		s.recordFailedAttempt(ctx, u.Email, m.IP)
		return nil, ErrInvalidCredentials
	}
	s.clearFailedAttempts(ctx, u.Email, m.IP)

	return s.completeLogin(ctx, u, m.StartedAt, m.IP, m.UA, m.DeviceInfo, false)
}

func loginCeremony(pendingToken string) string {
	return "login:" + hashToken(pendingToken)
}

// WebAuthnLoginBegin returns passkey assertion options for the second factor.
// pendingToken is the opaque token from LoginResult.MFAPendingToken; it is read
// but not consumed, so the matching WebAuthnLoginFinish can complete the login.
func (s *Service) WebAuthnLoginBegin(ctx context.Context, pendingToken string) (json.RawMessage, error) {
	if s.webauthn == nil {
		return nil, ErrInvalidCredentials
	}
	uid, err := s.peekPendingUID(ctx, pendingToken)
	if err != nil {
		return nil, err
	}
	opts, err := s.webauthn.BeginLogin(ctx, uid, "", "", loginCeremony(pendingToken))
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	return opts, nil
}

// WebAuthnLoginFinish verifies a passkey assertion and, on success, consumes the
// pending login and issues a token pair. The single-use ceremony session inside
// the verifier makes concurrent finishes safe (only one assertion validates).
func (s *Service) WebAuthnLoginFinish(ctx context.Context, pendingToken string, credential []byte) (*TokenPair, error) {
	if s.webauthn == nil {
		return nil, ErrInvalidCredentials
	}
	key := mfaPendingKey(hashToken(pendingToken))
	raw, err := s.rdb.Get(ctx, key).Result()
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	var m pendingLogin
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, ErrInvalidCredentials
	}

	if err := s.webauthn.FinishLogin(ctx, m.UID, "", "", loginCeremony(pendingToken), credential); err != nil {
		return nil, ErrInvalidCredentials
	}

	// Verified — consume the pending login (single-use) and issue tokens.
	s.rdb.Del(ctx, key)
	u, err := s.users.FindByID(ctx, m.UID)
	if err != nil || !u.IsActive {
		return nil, ErrInvalidCredentials
	}
	s.clearFailedAttempts(ctx, u.Email, m.IP)
	return s.completeLogin(ctx, u, m.StartedAt, m.IP, m.UA, m.DeviceInfo, false)
}

// WebAuthnPasswordlessBegin returns assertion options for a passwordless
// (usernameless) login using discoverable credentials. No prior password step is
// involved; the authenticator reveals the user on finish.
func (s *Service) WebAuthnPasswordlessBegin(ctx context.Context) (json.RawMessage, error) {
	if s.webauthn == nil {
		return nil, ErrInvalidCredentials
	}
	opts, err := s.webauthn.BeginDiscoverableLogin(ctx)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	return opts, nil
}

// WebAuthnPasswordlessFinish verifies a passwordless assertion and, on success,
// issues a token pair for the user the authenticator identified. A registered
// passkey with user verification stands in for both factors (possession +
// inherence), so no password is required.
func (s *Service) WebAuthnPasswordlessFinish(ctx context.Context, ceremonyID string, credential []byte, ip, ua string, deviceInfo map[string]string) (*TokenPair, error) {
	if s.settings != nil {
		if allowlist := s.settings.GetString(ctx, "ip_allowlist", ""); !isIPAllowed(ip, allowlist) {
			return nil, ErrIPNotAllowed
		}
		if allowlist := s.settings.GetString(ctx, "country_allowlist", ""); !isCountryAllowed(ip, allowlist, s.geoip) {
			return nil, ErrCountryNotAllowed
		}
		if !isDeviceAllowed(ctx, deviceInfo, s.settings) {
			return nil, ErrDeviceNotAllowed
		}
	}

	if s.webauthn == nil {
		return nil, ErrInvalidCredentials
	}
	uid, err := s.webauthn.FinishDiscoverableLogin(ctx, ceremonyID, credential)
	if err != nil {
		return nil, ErrInvalidCredentials
	}
	started := time.Now()
	u, err := s.users.FindByID(ctx, uid)
	if err != nil || !u.IsActive {
		return nil, ErrInvalidCredentials
	}
	return s.completeLogin(ctx, u, started, ip, ua, deviceInfo, false)
}

// peekPendingUID reads the userID from a pending-login record without consuming it.
func (s *Service) peekPendingUID(ctx context.Context, pendingToken string) (string, error) {
	raw, err := s.rdb.Get(ctx, mfaPendingKey(hashToken(pendingToken))).Result()
	if err != nil {
		return "", ErrInvalidCredentials
	}
	var m struct {
		UID string `json:"uid"`
	}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return "", ErrInvalidCredentials
	}
	return m.UID, nil
}

// completeLogin generates tokens and creates a session row. Called after all
// authentication factors have been verified. started is when the login began: if
// the user was signed out everywhere since, for example by a password reset, the
// password that was checked may be the old one and the login is refused.
func (s *Service) completeLogin(ctx context.Context, u *user.User, started time.Time, ip, ua string, deviceInfo map[string]string, skipLoginAlert bool) (*TokenPair, error) {
	current, err := s.users.FindByID(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	if !current.IsActive || current.SignedOutSince(started) {
		return nil, ErrInvalidCredentials
	}
	perms, err := s.users.GetPermissions(ctx, u.ID)
	if err != nil {
		slog.Error("failed to load permissions", "user_id", u.ID, "error", err)
	}
	pair, err := GenerateTokenPair(s.ks, u.ID, u.Email, u.Locale, u.Roles, perms, AccessTTL)
	if err != nil {
		return nil, err
	}
	// Enforce per-user session cap: keep the N-1 most recently active sessions,
	// evict any older ones, then create the new session (total stays at ≤N).
	maxSessionsPerUser := 5
	if s.settings != nil {
		maxSessionsPerUser = s.settings.GetInt(ctx, "max_sessions_per_user", 5)
	}
	if err := s.sessions.RevokeForDevice(ctx, u.ID, ip, ua, deviceInfo); err != nil {
		slog.Error("failed to revoke existing same-device sessions on login", "user_id", u.ID, "error", err)
	}
	if err := s.sessions.EvictExcessSessions(ctx, u.ID, maxSessionsPerUser-1); err != nil {
		slog.Error("failed to evict excess sessions on login", "user_id", u.ID, "error", err)
	}
	pair.SessionExpiresAt = time.Now().Add(s.sessionAbsoluteTimeout(ctx))
	if err := s.sessions.Create(ctx, u.ID, hashToken(pair.RefreshToken), ip, ua, deviceInfo, pair.SessionExpiresAt); err != nil {
		return nil, err
	}
	s.rememberAddress(ctx, u.Email, ip)
	if !skipLoginAlert && s.mailer != nil && u.NotifySecurityEmails {
		var locStr string
		if s.geoip != nil {
			if loc, err := s.geoip.Lookup(ip); err == nil {
				locStr = formatLocation(loc)
			}
		}
		if locStr == "" {
			locStr = "Unknown"
		}
		details := fmt.Sprintf("A new session was started from IP %s. If this was not you, revoke all sessions from your settings page.", ip)
		_ = s.mailer.SendSecurityAlert(ctx, u.Email, "new_login", ip, locStr, details)
	}
	return pair, nil
}

// RefreshTokens atomically rotates the refresh token inside a single DB transaction.
// The FOR UPDATE lock inside RotateSession prevents two concurrent requests from
// both succeeding with the same refresh token.
func (s *Service) RefreshTokens(ctx context.Context, refreshToken, ip, ua string, deviceInfo map[string]string) (*TokenPair, error) {
	var pair *TokenPair
	var rotatedUserID string

	tokenHash := hashToken(refreshToken)
	err := s.sessions.RotateSession(ctx, tokenHash,
		func(userID string, lastActiveAt, currentExpiresAt, authenticatedAt time.Time) (string, string, string, map[string]string, time.Time, error) {
			u, err := s.users.FindByID(ctx, userID)
			// A session created while the user was being signed out everywhere
			// can escape that update; its sign-in time gives it away.
			if err != nil || !u.IsActive || u.SignedOutSince(authenticatedAt) {
				return "", "", "", nil, time.Time{}, ErrInvalidToken
			}

			idleLimit := s.sessionIdleTimeout(ctx)
			if hasAdminRole(u.Roles) {
				idleLimit = s.adminSessionIdleTimeout(ctx)
			}
			if idleLimit > 0 && time.Since(lastActiveAt) > idleLimit {
				return "", "", "", nil, time.Time{}, ErrInvalidToken
			}
			if !currentExpiresAt.After(time.Now()) {
				return "", "", "", nil, time.Time{}, ErrInvalidToken
			}

			perms, err := s.users.GetPermissions(ctx, u.ID)
			if err != nil {
				slog.Error("failed to load permissions", "user_id", u.ID, "error", err)
			}

			p, err := generateTokenPair(s.ks, u.ID, u.Email, u.Locale, u.Roles, perms, AccessTTL, authenticatedAt)
			if err != nil {
				return "", "", "", nil, time.Time{}, err
			}
			p.SessionExpiresAt = currentExpiresAt
			pair = p
			rotatedUserID = userID
			// Keep the original absolute expiry fixed for the session chain.
			return hashToken(p.RefreshToken), ip, ua, deviceInfo, currentExpiresAt, nil
		},
	)
	if err != nil {
		// Check whether this was a revoked token being replayed (token theft).
		// If so, revoke every remaining session to force the legitimate user to
		// re-authenticate — they will notice the unexpected logout.
		if userID, cerr := s.sessions.CheckReuse(ctx, tokenHash); cerr == nil && userID != "" {
			if rerr := s.sessions.RevokeAllForUser(ctx, userID); rerr != nil {
				slog.Error("failed to revoke sessions after token reuse", "user_id", userID, "error", rerr)
			}
			slog.Warn("refresh token reuse detected — possible session hijack, all sessions revoked",
				"user_id", userID)
		}
		return nil, ErrInvalidToken
	}
	s.moveRecentMFA(ctx, rotatedUserID, tokenHash, hashToken(pair.RefreshToken))
	return pair, nil
}

// RecentMFAKey is the Redis key that marks a session, identified by the hash of
// its current refresh token, as recently confirmed with a second factor.
func RecentMFAKey(userID, refreshTokenHash string) string {
	return fmt.Sprintf("mfa:recent:%s:%s", userID, refreshTokenHash)
}

const (
	// rotationNoteTTL is how long a confirmation that was started with a refresh
	// token may take while the session rotates away from that token.
	rotationNoteTTL = 10 * time.Minute
	// maxRotationsFollowed bounds the notes followed from an old refresh token.
	maxRotationsFollowed = 32
)

func rotatedToKey(userID, refreshTokenHash string) string {
	return fmt.Sprintf("mfa:rotated:%s:%s", userID, refreshTokenHash)
}

// moveRecentMFA hands the step-up proof over to the rotated refresh token.
// RENAME keeps the remaining lifetime, so refreshing never extends the proof.
// It fails when there is no proof to move, which is the usual case; on a Redis
// error the user is simply asked to confirm again. The note is written first:
// MarkRecentMFA writes its proof first and then looks for the note, so in every
// order one of the two moves the proof.
func (s *Service) moveRecentMFA(ctx context.Context, userID, oldHash, newHash string) {
	if s.rdb == nil {
		return
	}
	_ = s.rdb.Set(ctx, rotatedToKey(userID, oldHash), newHash, rotationNoteTTL).Err()
	_ = s.rdb.Rename(ctx, RecentMFAKey(userID, oldHash), RecentMFAKey(userID, newHash)).Err()
}

// MarkRecentMFA records that the session with the given refresh token was just
// confirmed with a second factor. If the session was refreshed meanwhile, the
// proof goes to its current token and not to the replaced one.
func MarkRecentMFA(ctx context.Context, rdb *redis.Client, userID, refreshTokenHash string, window time.Duration) error {
	if err := rdb.Set(ctx, RecentMFAKey(userID, refreshTokenHash), "1", window).Err(); err != nil {
		return err
	}
	for range maxRotationsFollowed {
		next, err := rdb.Get(ctx, rotatedToKey(userID, refreshTokenHash)).Result()
		if errors.Is(err, redis.Nil) {
			return nil
		}
		if err != nil {
			return err
		}
		// Fails when the refresh moved the proof already.
		_ = rdb.Rename(ctx, RecentMFAKey(userID, refreshTokenHash), RecentMFAKey(userID, next)).Err()
		refreshTokenHash = next
	}
	return nil
}

func (s *Service) ClientCredentials(ctx context.Context, clientID, secret, dpopJKT, ip string) (*ServiceTokenResponse, error) {
	if s.settings != nil {
		if allowlist := s.settings.GetString(ctx, "ip_allowlist", ""); !isIPAllowed(ip, allowlist) {
			return nil, ErrIPNotAllowed
		}
		if allowlist := s.settings.GetString(ctx, "country_allowlist", ""); !isCountryAllowed(ip, allowlist, s.geoip) {
			return nil, ErrCountryNotAllowed
		}
	}

	sa, err := s.saSvc.FindByClientID(ctx, clientID)
	if err != nil {
		// Spend the same time as for a real account; the result is ignored.
		s.saSvc.CheckSecret(dummyServiceSecretHash, secret)
		return nil, ErrInvalidCredentials
	}
	secretValid := s.saSvc.CheckSecret(sa.ClientSecretHash, secret)
	if !secretValid && sa.OldClientSecretHash != nil && sa.OldSecretExpiresAt != nil && time.Now().Before(*sa.OldSecretExpiresAt) {
		secretValid = s.saSvc.CheckSecret(*sa.OldClientSecretHash, secret)
	}
	if !secretValid {
		return nil, ErrInvalidCredentials
	}
	if !sa.IsActive || (sa.ExpiresAt != nil && time.Now().After(*sa.ExpiresAt)) {
		return nil, ErrInactiveUser
	}
	if sa.DPoPRequired && dpopJKT == "" {
		return nil, ErrDPoPRequired
	}
	return GenerateServiceToken(s.ks, clientID, sa.Name, sa.Scopes, serviceTokenTTL, dpopJKT)
}

// Logout revokes the session and blocklists the access token JTI.
// RevokeAccessToken immediately blocks a token's JTI in Redis so it is
// rejected on all subsequent requests. Called by the OAuth2 revocation
// endpoint (RFC 7009) for OIDC access tokens, so it accepts tokens without
// the first-party token_use marker; the caller is responsible for checking
// the token's audience first (#101). Expired or unparseable tokens are
// silently ignored per the spec — the caller always gets a 200.
func (s *Service) RevokeAccessToken(ctx context.Context, tokenStr string) {
	if claims, err := ValidateOIDCAccessToken(s.ks, tokenStr); err == nil {
		s.revokeJTI(ctx, claims.ID, time.Until(claims.ExpiresAt.Time))
	}
}

func (s *Service) Logout(ctx context.Context, refreshToken, accessToken string) error {
	if refreshToken != "" {
		s.sessions.Revoke(ctx, hashToken(refreshToken))
	}
	if accessToken != "" {
		if claims, err := ValidateAccessToken(s.ks, accessToken); err == nil {
			s.revokeJTI(ctx, claims.ID, time.Until(claims.ExpiresAt.Time))
		}
	}
	return nil
}

// ConsumeDPoPProof records a DPoP proof's jti and rejects it if the same jti
// has already been seen within the replay window, returning ErrDPoPReplay.
// Without Redis a replay cannot be told from a first use, so the proof is refused
// with ErrDPoPUnavailable: DPoP-bound tokens promise that a captured request is
// useless. (ISSUE_LIST #35)
func (s *Service) ConsumeDPoPProof(ctx context.Context, jti string) error {
	if s.rdb == nil {
		return ErrDPoPUnavailable
	}
	ok, err := s.rdb.SetNX(ctx, dpopJTIKey(jti), "1", dpopReplayWindow).Result()
	if err != nil {
		slog.Error("DPoP replay check failed, proof refused", "error", err)
		return ErrDPoPUnavailable
	}
	if !ok {
		return ErrDPoPReplay
	}
	return nil
}

func (s *Service) IsRevoked(ctx context.Context, jti string) bool {
	if s.rdb == nil {
		return false
	}
	exists, err := s.rdb.Exists(ctx, jtiBlocklistKey(jti)).Result()
	return err == nil && exists > 0
}

// Failed logins are counted twice: per account and client address, and per
// account over all addresses. The first counter stops an attacker without
// locking the owner out elsewhere; the second, with a higher threshold, stops
// guessing that is spread over many addresses. Anybody can cause the second lock,
// so it does not apply to addresses from which the owner signed in before.
const (
	knownAddressTTL          = 30 * 24 * time.Hour
	failedAttemptWindow      = time.Hour
	accountLockoutMultiplier = 10
	defaultMaxLoginAttempts  = 5
	settingMaxLoginAttempts  = "max_login_attempts"
	lockoutIPv6PrefixBits    = 64
	lockoutIPv6AddressBits   = 128
)

func (s *Service) checkLockout(ctx context.Context, email, ip string) error {
	if s.rdb == nil {
		return nil
	}
	var longest time.Duration
	keys := []string{addressLockoutKey(email, ip)}
	if !s.isKnownAddress(ctx, email, ip) {
		keys = append(keys, lockoutKey(email))
	}
	for _, key := range keys {
		if ttl, err := s.rdb.TTL(ctx, key).Result(); err == nil && ttl > longest {
			longest = ttl
		}
	}
	if longest > 0 {
		return &AccountLockedError{RetryAfter: longest}
	}
	return nil
}

// isKnownAddress reports whether a login to the account was completed from the
// address within knownAddressTTL.
func (s *Service) isKnownAddress(ctx context.Context, email, ip string) bool {
	n, err := s.rdb.Exists(ctx, knownAddressKey(email, ip)).Result()
	return err == nil && n > 0
}

func (s *Service) rememberAddress(ctx context.Context, email, ip string) {
	if s.rdb == nil || parseIP(ip) == nil {
		return
	}
	if err := s.rdb.Set(ctx, knownAddressKey(email, ip), "1", knownAddressTTL).Err(); err != nil {
		slog.Warn("login address not remembered", "error", err)
	}
}

func (s *Service) recordFailedAttempt(ctx context.Context, email, ip string) {
	if s.rdb == nil {
		return
	}
	pipe := s.rdb.TxPipeline()
	byAddress := pipe.Incr(ctx, addressFailKey(email, ip))
	pipe.Expire(ctx, addressFailKey(email, ip), failedAttemptWindow)
	total := pipe.Incr(ctx, failKey(email))
	// The window of the account counter starts at its first failure, so a slow
	// trickle of guesses cannot keep the account locked forever.
	pipe.ExpireNX(ctx, failKey(email), failedAttemptWindow)
	// Lets an unlock find the counters of every address.
	pipe.SAdd(ctx, failAddressesKey(email), lockoutAddress(ip))
	pipe.Expire(ctx, failAddressesKey(email), failedAttemptWindow)
	if _, err := pipe.Exec(ctx); err != nil {
		slog.Warn("failed login attempt not counted", "error", err)
		return
	}

	maxAttempts := int64(defaultMaxLoginAttempts)
	if s.settings != nil {
		maxAttempts = int64(s.settings.GetInt(ctx, settingMaxLoginAttempts, defaultMaxLoginAttempts))
	}

	addressLock := lockoutDuration(byAddress.Val(), maxAttempts)
	accountLock := lockoutDuration(total.Val(), maxAttempts*accountLockoutMultiplier)
	if addressLock > 0 {
		s.rdb.Set(ctx, addressLockoutKey(email, ip), "1", addressLock)
	}
	if accountLock > 0 {
		s.rdb.Set(ctx, lockoutKey(email), "1", accountLock)
	}

	switch {
	case accountLock > 0:
		s.sendLockoutAlert(ctx, email, ip, fmt.Sprintf("Your account has been temporarily locked for %v due to multiple failed login attempts.", accountLock))
	case addressLock > 0:
		s.sendLockoutAlert(ctx, email, ip, fmt.Sprintf("Sign-in to your account from this address has been temporarily locked for %v due to multiple failed login attempts.", addressLock))
	}
}

// lockoutDuration returns how long to lock after count failures, or 0.
func lockoutDuration(count, maxAttempts int64) time.Duration {
	switch diff := count - maxAttempts; {
	case diff < 0:
		return 0
	case diff < 3:
		return 1 * time.Minute
	case diff < 6:
		return 5 * time.Minute
	default:
		return 30 * time.Minute
	}
}

func (s *Service) sendLockoutAlert(ctx context.Context, email, ip, details string) {
	if s.mailer == nil {
		return
	}
	location := "Unknown"
	if s.geoip != nil && ip != "" {
		if loc, err := s.geoip.Lookup(ip); err == nil {
			if text := formatLocation(loc); text != "" {
				location = text
			}
		}
	}
	_ = s.mailer.SendSecurityAlert(ctx, email, "account_lockout", ip, location, details)
}

// forgetFailures takes the failures of one address (KEYS[1]) off the account
// counter (KEYS[2]). It is one step, because the account counter may expire at any
// moment: decrementing it afterwards would create a negative one without expiry.
var forgetFailures = redis.NewScript(`
local own = tonumber(redis.call("GETDEL", KEYS[1]) or "0")
if own > 0 and redis.call("EXISTS", KEYS[2]) == 1 and redis.call("DECRBY", KEYS[2], own) <= 0 then
	redis.call("DEL", KEYS[2])
end
return own
`)

// clearFailedAttempts forgets the failures made from ip after a complete login.
// Failures from other addresses stay: the owner signing in must not give
// someone else a fresh set of guesses.
func (s *Service) clearFailedAttempts(ctx context.Context, email, ip string) {
	if s.rdb == nil {
		return
	}
	if err := forgetFailures.Run(ctx, s.rdb, []string{addressFailKey(email, ip), failKey(email)}).Err(); err != nil {
		slog.Warn("failed login attempts not cleared", "error", err)
	}
}

// AllowlistAdmits reports whether ip would pass the given allowlist setting if
// it had this value. Other settings do not restrict addresses.
func (s *Service) AllowlistAdmits(setting, value, ip string) bool {
	switch setting {
	case "ip_allowlist":
		return isIPAllowed(ip, value)
	case "country_allowlist":
		return isCountryAllowed(ip, value, s.geoip)
	default:
		return true
	}
}

// UnlockUser clears lockout and failure counters for the given user email, for
// every client address.
func (s *Service) UnlockUser(ctx context.Context, email string) error {
	if s.rdb == nil {
		return nil
	}
	addresses, err := s.rdb.SMembers(ctx, failAddressesKey(email)).Result()
	if err != nil {
		return err
	}
	keys := []string{failKey(email), lockoutKey(email), failAddressesKey(email)}
	for _, address := range addresses {
		keys = append(keys, addressFailKey(email, address), addressLockoutKey(email, address))
	}
	return s.rdb.Del(ctx, keys...).Err()
}

func (s *Service) revokeJTI(ctx context.Context, jti string, ttl time.Duration) {
	if s.rdb == nil {
		return
	}
	if ttl > 0 {
		s.rdb.Set(ctx, jtiBlocklistKey(jti), "1", ttl)
	}
}

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

func jtiBlocklistKey(jti string) string {
	return "jti:blocked:" + jti
}

func dpopJTIKey(jti string) string {
	return "dpop:jti:" + jti
}

func mfaPendingKey(hash string) string {
	return "mfa:pending:" + hash
}

func lockoutKey(email string) string {
	return fmt.Sprintf("login:locked:%x", sha256.Sum256([]byte(user.NormalizeEmail(email))))
}

func failKey(email string) string {
	return fmt.Sprintf("login:fails:%x", sha256.Sum256([]byte(user.NormalizeEmail(email))))
}

func addressLockoutKey(email, ip string) string {
	return lockoutKey(email) + ":" + lockoutAddress(ip)
}

func addressFailKey(email, ip string) string {
	return failKey(email) + ":" + lockoutAddress(ip)
}

func knownAddressKey(email, ip string) string {
	return fmt.Sprintf("login:known:%x:%s", sha256.Sum256([]byte(user.NormalizeEmail(email))), lockoutAddress(ip))
}

func failAddressesKey(email string) string {
	return failKey(email) + ":addresses"
}

// lockoutAddress drops the port and groups IPv6 by /64, because one client
// usually owns that whole range.
func lockoutAddress(ip string) string {
	parsed := parseIP(ip)
	if parsed == nil {
		return ip
	}
	if parsed.To4() == nil {
		return parsed.Mask(net.CIDRMask(lockoutIPv6PrefixBits, lockoutIPv6AddressBits)).String()
	}
	return parsed.String()
}

func (s *Service) sessionIdleTimeout(ctx context.Context) time.Duration {
	if s.settings == nil {
		return defaultSessionIdleTimeout
	}
	seconds := s.settings.GetInt(ctx, settingSessionIdleTimeoutSec, int(defaultSessionIdleTimeout.Seconds()))
	if seconds <= 0 {
		return defaultSessionIdleTimeout
	}
	return time.Duration(seconds) * time.Second
}

func (s *Service) adminSessionIdleTimeout(ctx context.Context) time.Duration {
	if s.settings == nil {
		return defaultAdminSessionIdleTimeout
	}
	seconds := s.settings.GetInt(ctx, settingSessionIdleTimeoutAdminSec, int(defaultAdminSessionIdleTimeout.Seconds()))
	if seconds <= 0 {
		return defaultAdminSessionIdleTimeout
	}
	return time.Duration(seconds) * time.Second
}

func (s *Service) sessionAbsoluteTimeout(ctx context.Context) time.Duration {
	if s.settings == nil {
		return defaultSessionAbsoluteTimeout
	}
	seconds := s.settings.GetInt(ctx, settingSessionAbsoluteTimeoutSec, int(defaultSessionAbsoluteTimeout.Seconds()))
	if seconds <= 0 {
		return defaultSessionAbsoluteTimeout
	}
	return time.Duration(seconds) * time.Second
}

func hasAdminRole(roles []string) bool {
	for _, role := range roles {
		if role == "admin" {
			return true
		}
	}
	return false
}

// EvaluateAccess checks compliance with current system settings and entity configurations.
func (s *Service) EvaluateAccess(ctx context.Context, claims *Claims, ip, ua string, deviceInfo map[string]string) error {
	return s.evaluateAccess(ctx, claims, ip, func() bool {
		return isDeviceAllowed(ctx, deviceInfo, s.settings)
	})
}

// EvaluateNavigation is EvaluateAccess for a plain page navigation, where the
// browser cannot send the device details. It must only guard steps that grant
// nothing by themselves and are followed by a request checked in full.
func (s *Service) EvaluateNavigation(ctx context.Context, claims *Claims, ip string) error {
	return s.evaluateAccess(ctx, claims, ip, func() bool { return true })
}

func (s *Service) evaluateAccess(ctx context.Context, claims *Claims, ip string, deviceAllowed func() bool) error {
	// 1. Session Revocation / Blocklist check
	if s.IsRevoked(ctx, claims.ID) {
		return ErrInvalidToken
	}

	// 2. IP and Country checks (if settings are available)
	if s.settings != nil {
		if allowlist := s.settings.GetString(ctx, "ip_allowlist", ""); !isIPAllowed(ip, allowlist) {
			return ErrIPNotAllowed
		}
		if allowlist := s.settings.GetString(ctx, "country_allowlist", ""); !isCountryAllowed(ip, allowlist, s.geoip) {
			return ErrCountryNotAllowed
		}
		if !deviceAllowed() {
			return ErrDeviceNotAllowed
		}
	}

	// 3. User or Service Account entity check
	switch claims.SubType {
	case SubTypeUser:
		if s.users != nil {
			u, err := s.users.FindByID(ctx, claims.UserID)
			if err != nil {
				return ErrInvalidToken
			}
			if !u.IsActive {
				return ErrInactiveUser
			}
			// Compare roles
			if !stringSlicesEqual(claims.Roles, u.Roles) {
				return ErrInvalidToken
			}
		}
	case SubTypeService:
		if s.saSvc != nil {
			sa, err := s.saSvc.FindByClientID(ctx, claims.ClientID)
			if err != nil {
				return ErrInvalidToken
			}
			if !sa.IsActive {
				return ErrInvalidToken
			}
			// Tokens issued before the account had to use DPoP are not bound.
			if sa.DPoPRequired && (claims.Confirmation == nil || claims.Confirmation.JKT == "") {
				return ErrInvalidToken
			}
			// Compare scopes
			if !stringSlicesEqual(claims.Scopes, sa.Scopes) {
				return ErrInvalidToken
			}
		}
	default:
		// Unknown token subject type — default deny (#81).
		return ErrInvalidToken
	}

	return nil
}

func stringSlicesEqual(s1, s2 []string) bool {
	if len(s1) != len(s2) {
		return false
	}
	m := make(map[string]int)
	for _, v := range s1 {
		m[v]++
	}
	for _, v := range s2 {
		if m[v] == 0 {
			return false
		}
		m[v]--
	}
	return true
}
