package auth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var (
	ErrInvalidToken = errors.New("invalid_token")
	ErrExpiredToken = errors.New("token_expired")
)

const (
	SubTypeUser    = "user"
	SubTypeService = "service"
)

const (
	// TokenUseSession marks first-party browser session tokens; TokenUseService
	// marks service-account tokens. OIDC access tokens issued to external
	// clients carry no token_use claim, which is how ValidateAccessToken tells
	// them apart from first-party tokens (audience-confusion protection, #81).
	TokenUseSession = "session"
	TokenUseService = "service"
)

type Confirmation struct {
	JKT string `json:"jkt,omitempty"`
}

type Claims struct {
	// User token fields
	UserID      string   `json:"uid,omitempty"`
	Email       string   `json:"email,omitempty"`
	Locale      string   `json:"locale,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Permissions []string `json:"perms,omitempty"`

	// Service token fields
	ClientID string   `json:"cid,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`

	// Common
	SubType string `json:"sub_type"`

	// TokenUse distinguishes first-party tokens (session/service) from OIDC
	// access tokens issued to external clients (empty).
	TokenUse string `json:"token_use,omitempty"`

	Confirmation *Confirmation `json:"cnf,omitempty"`

	// LoginID names the sign-in this session token goes back to. It stays the same
	// when the session is refreshed.
	LoginID string `json:"sid,omitempty"`

	// Generation is the user's auth generation at the sign-in; see
	// user.User.AuthGeneration. Tokens issued before it existed count as 0, the
	// generation of everybody who was not signed out everywhere since.
	Generation int64 `json:"gen,omitempty"`

	// SignedInAt is the time of the sign-in in Unix milliseconds. It stays the
	// same when the session is refreshed, unlike the issue time.
	SignedInAt int64 `json:"signed_in_ms,omitempty"`

	jwt.RegisteredClaims
}

// AuthenticatedAt returns when the user signed in. Tokens issued before the
// claim existed only carry their issue time.
func (c *Claims) AuthenticatedAt() time.Time {
	switch {
	case c.SignedInAt > 0:
		return time.UnixMilli(c.SignedInAt)
	case c.IssuedAt != nil:
		return c.IssuedAt.Time
	default:
		return time.Time{}
	}
}

// HasPermission checks whether this token carries the given resource:action.
func (c *Claims) HasPermission(resource, action string) bool {
	perm := resource + ":" + action
	list := c.Permissions
	if c.SubType == SubTypeService {
		list = c.Scopes
	}
	for _, p := range list {
		if p == perm {
			return true
		}
	}
	return false
}

type TokenPair struct {
	AccessToken  string
	RefreshToken string
	// SessionExpiresAt is when the session ends for good; refreshing does not
	// extend it.
	SessionExpiresAt time.Time
}

type ServiceTokenResponse struct {
	AccessToken string
	ExpiresIn   int64
}

// signIn identifies one sign-in of a user, from the login until the session ends.
type signIn struct {
	id         string
	generation int64
	at         time.Time
}

// newSignIn is a sign-in at this moment. The time is cut to what a token can
// carry, so that the token and the database never disagree about it.
func newSignIn(generation int64) signIn {
	return signIn{id: uuid.NewString(), generation: generation, at: time.Now().Truncate(time.Millisecond)}
}

// GenerateTokenPair issues the tokens of a user who signs in now and was never
// signed out everywhere.
func GenerateTokenPair(ks *KeyStore, userID, email, locale string, roles, permissions []string, accessTTL time.Duration) (*TokenPair, error) {
	return generateTokenPair(ks, userID, email, locale, roles, permissions, accessTTL, newSignIn(0))
}

func generateTokenPair(ks *KeyStore, userID, email, locale string, roles, permissions []string, accessTTL time.Duration, login signIn) (*TokenPair, error) {
	now := time.Now()
	claims := Claims{
		UserID:      userID,
		Email:       email,
		Locale:      locale,
		Roles:       roles,
		Permissions: permissions,
		SubType:     SubTypeUser,
		TokenUse:    TokenUseSession,
		LoginID:     login.id,
		Generation:  login.generation,
		SignedInAt:  login.at.UnixMilli(),
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			ExpiresAt: jwt.NewNumericDate(now.Add(accessTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}

	signed, err := signClaims(ks, claims)
	if err != nil {
		return nil, err
	}

	refresh, err := generateOpaqueToken()
	if err != nil {
		return nil, err
	}

	return &TokenPair{AccessToken: signed, RefreshToken: refresh}, nil
}

func GenerateServiceToken(ks *KeyStore, clientID, name string, scopes []string, ttl time.Duration, dpopJKT string) (*ServiceTokenResponse, error) {
	now := time.Now()
	claims := Claims{
		ClientID: clientID,
		Scopes:   scopes,
		SubType:  SubTypeService,
		TokenUse: TokenUseService,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   name,
			ID:        uuid.NewString(),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(now),
		},
	}
	if dpopJKT != "" {
		claims.Confirmation = &Confirmation{
			JKT: dpopJKT,
		}
	}

	signed, err := signClaims(ks, claims)
	if err != nil {
		return nil, err
	}

	return &ServiceTokenResponse{
		AccessToken: signed,
		ExpiresIn:   int64(ttl.Seconds()),
	}, nil
}

// ValidateAccessToken validates a first-party access token (internal session or
// service-account token). Tokens without a recognized token_use claim — such as
// OIDC access tokens issued to external clients — are rejected so they cannot
// be replayed against the internal /api/v1 surface (#81).
func ValidateAccessToken(ks *KeyStore, tokenStr string) (*Claims, error) {
	claims, err := validateToken(ks, tokenStr)
	if err != nil {
		return nil, err
	}
	if claims.TokenUse != TokenUseSession && claims.TokenUse != TokenUseService {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

// ValidateOIDCAccessToken validates signature and expiry only, without the
// first-party token_use requirement. Used by OIDC endpoints (UserInfo,
// Introspect, Revoke) that legitimately accept external-client tokens.
func ValidateOIDCAccessToken(ks *KeyStore, tokenStr string) (*Claims, error) {
	return validateToken(ks, tokenStr)
}

func validateToken(ks *KeyStore, tokenStr string) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, ErrInvalidToken
		}
		pub, alg, exists := ks.PublicKey(kid)
		if !exists {
			return nil, ErrInvalidToken
		}
		// Reject tokens whose alg header does not match the algorithm of the
		// key identified by kid (algorithm-confusion protection).
		if t.Method.Alg() != alg {
			return nil, ErrInvalidToken
		}
		return pub, nil
	})
	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, ErrExpiredToken
		}
		return nil, ErrInvalidToken
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, ErrInvalidToken
	}
	return claims, nil
}

func signClaims(ks *KeyStore, claims Claims) (string, error) {
	return ks.Sign(claims)
}

func generateOpaqueToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
