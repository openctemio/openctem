SET LOCAL lock_timeout = '2s';

-- An authenticator set up through a company's sign-in counts only in the
-- organizations listed for it (no row: nowhere). Existing authenticators keep
-- organization_only = FALSE and count everywhere, as before.
ALTER TABLE user_mfa
    ADD COLUMN IF NOT EXISTS organization_only BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS user_mfa_organizations (
    user_id    UUID NOT NULL REFERENCES user_mfa(user_id) ON DELETE CASCADE,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, tenant_id)
);
CREATE INDEX IF NOT EXISTS idx_user_mfa_organizations_tenant ON user_mfa_organizations (tenant_id);

-- Codes that stand for the password while such an authenticator is set up:
-- mailed to the account's own address, or issued by a platform administrator.
CREATE TABLE IF NOT EXISTS user_proof_codes (
    id         UUID PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id  UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    session_id UUID REFERENCES sessions(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('mail', 'platform')),
    code_hash  TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    issued_by  UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_proof_codes_user ON user_proof_codes (user_id, kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_proof_codes_session ON user_proof_codes (session_id);
CREATE INDEX IF NOT EXISTS idx_user_proof_codes_tenant ON user_proof_codes (tenant_id);

-- The session's second step used an authenticator that counts only in some
-- organizations. Recorded at sign-in: it does not change if the authenticator
-- later counts everywhere.
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS second_step_limited BOOLEAN NOT NULL DEFAULT FALSE;

-- A step-up stands where it was made. step_up_tenant_id is set when the
-- account's authenticator counts only in some organizations: the stamp is then
-- accepted only for that organization. NULL: accepted everywhere, as before.
-- The nil UUID, which no organization has, marks a step-up made outside any
-- organization: it serves acts on the account only. No foreign key, for that
-- value and because a deleted organization must not widen a stamp to NULL.
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS step_up_tenant_id UUID;

-- TRUE: the step-up is a fresh sign-in at the session's identity provider;
-- FALSE: a code or password given here. NULL: not known.
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS step_up_by_provider BOOLEAN;

-- The identity provider said when it authenticated the person, whatever the
-- age of that time: an old stated time asks to sign in again, none at all
-- means signing in again would not help.
ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS idp_auth_time_stated BOOLEAN NOT NULL DEFAULT FALSE;

-- A mailed code that never left does not count against the hourly limit; it
-- still counts against the day.
ALTER TABLE user_proof_codes
    ADD COLUMN IF NOT EXISTS undelivered_at TIMESTAMPTZ;
