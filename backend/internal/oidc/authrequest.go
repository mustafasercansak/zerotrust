package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/zerotrust/backend/internal/auth"
)

const (
	// authRequestTTL is how long the user may take to answer the consent page.
	authRequestTTL = 10 * time.Minute
	// reauthTTL is how long a sign-in that a client asked for may take.
	reauthTTL = 30 * time.Minute
)

// ErrAuthRequestInvalid means the consent does not belong to a pending
// authorization request of this user.
var ErrAuthRequestInvalid = errors.New("invalid_authorization_request")

// AuthRequest is an authorization request that passed every check of the
// authorize endpoint and waits for the user's consent. The consent can only
// answer it, not change it.
type AuthRequest struct {
	UserID              string    `json:"user_id"`
	ClientID            string    `json:"client_id"`
	RedirectURI         string    `json:"redirect_uri"`
	Scopes              []string  `json:"scopes"`
	CodeChallenge       string    `json:"code_challenge,omitempty"`
	CodeChallengeMethod string    `json:"code_challenge_method,omitempty"`
	Nonce               string    `json:"nonce,omitempty"`
	State               string    `json:"state,omitempty"`
	AuthTime            time.Time `json:"auth_time"` // sign-in that satisfied prompt and max_age
}

// answeredBy reports whether the consent comes from the user who made the
// request, signed in at least as recently, and shows what was asked for.
func (a *AuthRequest) answeredBy(claims *auth.Claims, clientID string, scopes []string) bool {
	return a.UserID == claims.UserID &&
		claims.AuthenticatedAt().Unix() >= a.AuthTime.Unix() &&
		a.ClientID == clientID &&
		slices.Equal(a.Scopes, scopes)
}

// AuthRequestStore keeps pending authorization requests in Redis.
type AuthRequestStore struct {
	rdb *redis.Client
}

func NewAuthRequestStore(rdb *redis.Client) *AuthRequestStore {
	return &AuthRequestStore{rdb: rdb}
}

// Save stores the request and returns the ID the consent has to name.
func (s *AuthRequestStore) Save(ctx context.Context, req *AuthRequest) (string, error) {
	return s.save(ctx, authRequestKey, req, authRequestTTL)
}

// Peek returns a pending request without using it up, because the consent may
// first be answered with a demand for a second factor.
func (s *AuthRequestStore) Peek(ctx context.Context, id string) (*AuthRequest, error) {
	raw, err := s.rdb.Get(ctx, authRequestKey(id)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrAuthRequestInvalid
	}
	if err != nil {
		return nil, err
	}
	var req AuthRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// Consume uses the request up. Only one caller succeeds.
func (s *AuthRequestStore) Consume(ctx context.Context, id string) error {
	deleted, err := s.rdb.Del(ctx, authRequestKey(id)).Result()
	if err == nil && deleted == 0 {
		return ErrAuthRequestInvalid
	}
	return err
}

// reauthentication records that a request was sent to the login page because the
// client asked for a new sign-in.
type reauthentication struct {
	Since   int64  `json:"since"`
	Request string `json:"request"`
}

// SaveReauth starts a re-authentication for the request with the given query and
// returns its ID.
func (s *AuthRequestStore) SaveReauth(ctx context.Context, query url.Values) (string, error) {
	return s.save(ctx, reauthKey, reauthentication{Since: time.Now().Unix(), Request: requestDigest(query)}, reauthTTL)
}

// TakeReauth reports whether signedIn completes the re-authentication named in
// query, and uses it up. It counts for one passage of the same request, so a
// client cannot declare an older sign-in to be the new one.
func (s *AuthRequestStore) TakeReauth(ctx context.Context, query url.Values, signedIn time.Time) bool {
	id := query.Get(reauthParam)
	if id == "" {
		return false
	}
	raw, err := s.rdb.Get(ctx, reauthKey(id)).Bytes()
	if err != nil {
		return false
	}
	var re reauthentication
	if err := json.Unmarshal(raw, &re); err != nil || re.Request != requestDigest(query) || signedIn.Unix() < re.Since {
		return false
	}
	deleted, err := s.rdb.Del(ctx, reauthKey(id)).Result()
	return err == nil && deleted == 1
}

func (s *AuthRequestStore) save(ctx context.Context, key func(string) string, value any, ttl time.Duration) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	id := uuid.NewString()
	return id, s.rdb.Set(ctx, key(id), data, ttl).Err()
}

// requestDigest identifies an authorization request by all of its parameters
// except the one that names the re-authentication.
func requestDigest(query url.Values) string {
	rest := url.Values{}
	for name, values := range query {
		if name != reauthParam {
			rest[name] = values
		}
	}
	sum := sha256.Sum256([]byte(rest.Encode()))
	return hex.EncodeToString(sum[:])
}

func authRequestKey(id string) string { return "oauth2:request:" + id }

func reauthKey(id string) string { return "oauth2:reauth:" + id }
