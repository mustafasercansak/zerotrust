-- auth_generation grows by one whenever a user is signed out everywhere, in the
-- same transaction as a new password. Sessions, tokens and pending logins carry
-- the generation they began in, so nothing from before survives, even when Redis
-- is down or a login runs at the same moment. Everything that exists at the
-- upgrade belongs to generation 0.
ALTER TABLE users ADD COLUMN IF NOT EXISTS auth_generation BIGINT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS auth_generation BIGINT NOT NULL DEFAULT 0;
-- login_id names the sign-in a session goes back to. A refresh replaces the
-- session row and keeps it.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS login_id UUID NOT NULL DEFAULT gen_random_uuid();
