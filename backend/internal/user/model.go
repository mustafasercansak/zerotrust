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
	// SessionsRevokedAt is when the user was last signed out everywhere, nil if
	// never. Only FindByID fills it.
	SessionsRevokedAt *time.Time `db:"sessions_revoked_at"`
}

// SignedOutSince reports whether the user was signed out everywhere at or after
// issued, which makes anything issued then worthless.
func (u *User) SignedOutSince(issued time.Time) bool {
	return u.SessionsRevokedAt != nil && !issued.After(*u.SessionsRevokedAt)
}
