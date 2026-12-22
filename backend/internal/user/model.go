package user

import (
	"errors"
	"time"
)

var ErrInvalidProfile = errors.New("invalid_profile")

type User struct {
	ID                   string    `db:"id"`
	Email                string    `db:"email"`
	FirstName            string    `db:"first_name"`
	LastName             string    `db:"last_name"`
	HasAvatar            bool      `db:"has_avatar"`
	PasswordHash         string    `db:"password_hash"`
	Locale               string    `db:"locale"`
	NotifySecurityEmails bool      `db:"notify_security_emails"`
	IsActive             bool      `db:"is_active"`
	CreatedAt            time.Time `db:"created_at"`
	UpdatedAt            time.Time `db:"updated_at"`
	Roles                []string
	// AuthGeneration grows by one whenever the user is signed out everywhere, for
	// example by a new password. Sessions, tokens and pending logins carry the
	// generation they began in and are worthless in any other. Only FindByID and
	// FindByEmail fill it.
	AuthGeneration int64 `db:"auth_generation"`
}
