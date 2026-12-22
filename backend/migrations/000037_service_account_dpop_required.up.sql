-- Accounts with this flag only get tokens that are bound to a client key (DPoP).
ALTER TABLE service_accounts ADD COLUMN IF NOT EXISTS dpop_required BOOLEAN NOT NULL DEFAULT FALSE;
