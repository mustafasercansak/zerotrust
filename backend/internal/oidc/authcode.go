package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

var ErrAuthCodeNotFound = errors.New("auth_code_not_found")
var ErrAuthCodeExpired = errors.New("auth_code_expired")

type AuthCodeSession struct {
	Code                string    `json:"code"`
	UserID              string    `json:"user_id"`
	ClientID            string    `json:"client_id"`
	RedirectURI         string    `json:"redirect_uri"`
	Scopes              []string  `json:"scopes"`
	CodeChallenge       string    `json:"code_challenge,omitempty"`
	CodeChallengeMethod string    `json:"code_challenge_method,omitempty"`
	Nonce               string    `json:"nonce,omitempty"`
	AuthTime            time.Time `json:"auth_time"`
	// Generation is the auth generation of the session that gave the consent; a
	// sign-out everywhere after it makes the code worthless.
	Generation int64 `json:"generation,omitempty"`
}

type AuthCodeStore struct {
	rdb *redis.Client
	ttl time.Duration
}

func NewAuthCodeStore(rdb *redis.Client) *AuthCodeStore {
	return &AuthCodeStore{
		rdb: rdb,
		ttl: 5 * time.Minute,
	}
}

func (s *AuthCodeStore) Save(ctx context.Context, session *AuthCodeSession) error {
	data, err := json.Marshal(session)
	if err != nil {
		return err
	}

	return s.rdb.Set(ctx, authCodeKey(session.Code), data, s.ttl).Err()
}

// SaveAnswer stores the code and uses up the pending request it answers. Either
// both happen or neither. ErrAuthRequestInvalid means the request is gone.
func (s *AuthCodeStore) SaveAnswer(ctx context.Context, requestID string, session *AuthCodeSession) error {
	data, err := json.Marshal(session)
	if err != nil {
		return err
	}
	stored, err := answerWithCode.Run(ctx, s.rdb,
		[]string{authRequestKey(requestID), authCodeKey(session.Code)}, data, s.ttl.Milliseconds()).Int()
	if err == nil && stored == 0 {
		return ErrAuthRequestInvalid
	}
	return err
}

func authCodeKey(code string) string { return "oauth2:code:" + code }

func (s *AuthCodeStore) GetAndConsume(ctx context.Context, code string) (*AuthCodeSession, error) {
	val, err := s.rdb.GetDel(ctx, authCodeKey(code)).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, ErrAuthCodeNotFound
		}
		return nil, err
	}

	var session AuthCodeSession
	if err := json.Unmarshal([]byte(val), &session); err != nil {
		return nil, err
	}

	return &session, nil
}
