-- When the user was last signed out everywhere. Written in the same transaction
-- as a password change, so nothing issued before it survives, even when Redis is
-- down or a refresh runs at the same moment. NULL: never.
ALTER TABLE users ADD COLUMN IF NOT EXISTS sessions_revoked_at TIMESTAMPTZ;
