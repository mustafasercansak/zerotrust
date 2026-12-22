-- When the user really signed in. A refresh replaces the session row, so
-- created_at only tells when the token was last rotated. OIDC reports this time
-- as auth_time and compares it with max_age.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS authenticated_at TIMESTAMPTZ;
-- The sign-in time of existing sessions is not known; created_at is the closest value.
UPDATE sessions SET authenticated_at = created_at WHERE authenticated_at IS NULL;
ALTER TABLE sessions ALTER COLUMN authenticated_at SET DEFAULT NOW();
ALTER TABLE sessions ALTER COLUMN authenticated_at SET NOT NULL;
