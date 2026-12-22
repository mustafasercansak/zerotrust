package user

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrSignedOut means the user was signed out everywhere, deactivated or deleted
// since the sign-in in whose name something was to be stored.
var ErrSignedOut = errors.New("signed_out_everywhere")

// HoldGeneration makes sure that the user is active and still in the given auth
// generation until tx ends. A sign-out everywhere changes the user row, so it
// either came first and this returns ErrSignedOut, or it waits for tx and then
// sees everything tx stored. Lock the user before any row that a sign-out
// changes after it, such as a session; otherwise the two can block each other.
func HoldGeneration(ctx context.Context, tx pgx.Tx, userID string, generation int64) error {
	return holdGeneration(ctx, tx, userID, generation, "FOR SHARE")
}

// HoldGenerationAlone is HoldGeneration for a transaction that also decides about
// other sessions of the user: two of them take turns.
func HoldGenerationAlone(ctx context.Context, tx pgx.Tx, userID string, generation int64) error {
	return holdGeneration(ctx, tx, userID, generation, "FOR NO KEY UPDATE")
}

// HoldAlone lets transactions that change sessions of one user take turns,
// whatever the user's generation is. Without it two of them can lock the same
// sessions in a different order and block each other, or miss the session that a
// refresh is storing.
func HoldAlone(ctx context.Context, tx pgx.Tx, userID string) error {
	_, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID)
	return err
}

func holdGeneration(ctx context.Context, tx pgx.Tx, userID string, generation int64, lock string) error {
	var one int
	err := tx.QueryRow(ctx, `
		SELECT 1 FROM users WHERE id = $1 AND is_active AND auth_generation = $2 `+lock,
		userID, generation).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSignedOut
	}
	return err
}
