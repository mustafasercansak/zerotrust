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
	LoginID             string    `json:"login_id,omitempty"` // sign-in that satisfied prompt and max_age
	AuthTime            time.Time `json:"auth_time"`          // and when it was
}

// answeredBy reports whether the consent comes from the user who made the
// request, with the same or a later sign-in, and shows what was asked for.
func (a *AuthRequest) answeredBy(claims *auth.Claims, clientID string, scopes []string) bool {
	sameLogin := claims.LoginID != "" && claims.LoginID == a.LoginID
	return a.UserID == claims.UserID &&
		(sameLogin || !claims.AuthenticatedAt().Before(a.AuthTime)) &&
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

// answerWithCode replaces a pending request by the authorization code that
// answers it, in one step: one consent gives one code, and a consent whose code
// was not stored can be given again. The second condition lets a command pass that
// is repeated because its reply was lost. SET comes first: Redis does not undo a
// script that fails halfway, and the request must survive a code that could not be
// stored. When the browser loses the answer after both, the user starts again at
// the client; the code is not kept for a second answer, because whoever repeats
// the request would then receive it too.
var answerWithCode = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 0 and redis.call('EXISTS', KEYS[2]) == 0 then
	return 0
end
redis.call('SET', KEYS[2], ARGV[1], 'PX', ARGV[2])
redis.call('DEL', KEYS[1])
return 1
`)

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
	Since   time.Time `json:"since"`
	LoginID string    `json:"login_id,omitempty"` // sign-in the browser had, if any
	Request string    `json:"request"`
}

// completedBy reports whether the sign-in of claims is a new one. The time rules
// out every older sign-in, also one from another browser; the login ID rules out
// the one the user was sent away with, whatever the clock says.
func (re *reauthentication) completedBy(claims *auth.Claims) bool {
	return claims.LoginID != "" && claims.LoginID != re.LoginID &&
		!claims.AuthenticatedAt().Before(re.Since.Truncate(time.Millisecond))
}

// SaveReauth starts a re-authentication for the request with the given query and
// returns its ID. claims are those of the current session, nil without one.
func (s *AuthRequestStore) SaveReauth(ctx context.Context, query url.Values, claims *auth.Claims) (string, error) {
	re := reauthentication{Since: time.Now(), Request: requestDigest(query)}
	if claims != nil {
		re.LoginID = claims.LoginID
	}
	return s.save(ctx, reauthKey, re, reauthTTL)
}

// TakeReauth reports whether the sign-in of claims completes the
// re-authentication named in query, and uses it up. It counts for one passage of
// the same request, so a client cannot declare an older sign-in to be the new one.
func (s *AuthRequestStore) TakeReauth(ctx context.Context, query url.Values, claims *auth.Claims) bool {
	id := query.Get(reauthParam)
	if id == "" {
		return false
	}
	raw, err := s.rdb.Get(ctx, reauthKey(id)).Bytes()
	if err != nil {
		return false
	}
	var re reauthentication
	if err := json.Unmarshal(raw, &re); err != nil || re.Request != requestDigest(query) || !re.completedBy(claims) {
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
