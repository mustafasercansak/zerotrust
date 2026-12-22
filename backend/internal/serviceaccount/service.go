package serviceaccount

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zerotrust/backend/internal/auth"
)

var ErrUnknownScope = errors.New("unknown_scope")
var ErrForbiddenScope = errors.New("forbidden_scope")

type serviceAccountRepository interface {
	Create(ctx context.Context, name, createdBy string, scopes []string, expiresAt *time.Time, dpopRequired bool) (*ServiceAccount, string, error)
	Update(ctx context.Context, id, name string, scopes []string, expiresAt *time.Time, active bool, dpopRequired *bool) (*ServiceAccount, error)
	Get(ctx context.Context, id string) (*ServiceAccount, error)
	FindByClientID(ctx context.Context, clientID string) (*ServiceAccount, error)
	List(ctx context.Context, p ListParams) (ListResult, error)
	Revoke(ctx context.Context, id string) error
	SetActive(ctx context.Context, id string, active bool) error
	CheckSecret(hash, secret string) bool
	// RotateSecret asks authorize with the account's scopes, which cannot change
	// until the new secret is stored. An error from it stops the rotation.
	RotateSecret(ctx context.Context, id string, revokeOld bool, authorize func(scopes []string) error) (*ServiceAccount, string, error)
}

type Service struct {
	repo           serviceAccountRepository
	scopeValidator interface {
		allPermissions(ctx context.Context) (map[string]bool, error)
	}
}

func NewService(repo *Repository) *Service {
	return &Service{repo: repo, scopeValidator: repo}
}

// Create creates a new service account and returns it along with the plaintext secret.
// The secret is shown only once — store it immediately.
// Each requested scope must exist in the permissions table, and the caller must hold it.
func (s *Service) Create(ctx context.Context, name, createdBy string, caller *auth.Claims, scopes []string, expiresAt *time.Time, dpopRequired bool) (*ServiceAccount, string, error) {
	if err := s.validateScopes(ctx, caller, scopes); err != nil {
		return nil, "", err
	}
	return s.repo.Create(ctx, name, createdBy, scopes, expiresAt, dpopRequired)
}

func (s *Service) Update(ctx context.Context, id, name string, caller *auth.Claims, scopes []string, expiresAt *time.Time, active bool, dpopRequired *bool) (*ServiceAccount, error) {
	if err := s.validateScopes(ctx, caller, scopes); err != nil {
		return nil, err
	}
	return s.repo.Update(ctx, id, name, scopes, expiresAt, active, dpopRequired)
}

func (s *Service) validateScopes(ctx context.Context, caller *auth.Claims, scopes []string) error {
	if len(scopes) > 0 {
		known, err := s.scopeValidator.allPermissions(ctx)
		if err != nil {
			return err
		}
		for _, scope := range scopes {
			if !known[scope] {
				return fmt.Errorf("%w: %q", ErrUnknownScope, scope)
			}
			if !callerHolds(caller, scope) {
				return fmt.Errorf("%w: %q", ErrForbiddenScope, scope)
			}
		}
	}
	return nil
}

func callerHolds(caller *auth.Claims, scope string) bool {
	resource, action, ok := strings.Cut(scope, ":")
	return ok && caller != nil && caller.HasPermission(resource, action)
}

func (s *Service) Get(ctx context.Context, id string) (*ServiceAccount, error) {
	return s.repo.Get(ctx, id)
}

func (s *Service) FindByClientID(ctx context.Context, clientID string) (*ServiceAccount, error) {
	return s.repo.FindByClientID(ctx, clientID)
}

func (s *Service) List(ctx context.Context, p ListParams) (ListResult, error) {
	return s.repo.List(ctx, p)
}

func (s *Service) Revoke(ctx context.Context, id string) error {
	return s.repo.Revoke(ctx, id)
}

func (s *Service) SetActive(ctx context.Context, id string, active bool) error {
	return s.repo.SetActive(ctx, id, active)
}

func (s *Service) CheckSecret(hash, secret string) bool {
	return s.repo.CheckSecret(hash, secret)
}

// RotateSecret issues a new secret. Whoever reads it can do everything the
// account can, so the caller must hold all of its scopes, as for creating one.
// The old secret keeps working for one hour unless revokeOld is set.
func (s *Service) RotateSecret(ctx context.Context, id string, caller *auth.Claims, revokeOld bool) (*ServiceAccount, string, error) {
	return s.repo.RotateSecret(ctx, id, revokeOld, func(scopes []string) error {
		for _, scope := range scopes {
			if !callerHolds(caller, scope) {
				return fmt.Errorf("%w: %q", ErrForbiddenScope, scope)
			}
		}
		return nil
	})
}
