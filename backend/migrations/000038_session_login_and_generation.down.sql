ALTER TABLE sessions DROP COLUMN IF EXISTS login_id;
ALTER TABLE sessions DROP COLUMN IF EXISTS auth_generation;
ALTER TABLE users DROP COLUMN IF EXISTS auth_generation;
