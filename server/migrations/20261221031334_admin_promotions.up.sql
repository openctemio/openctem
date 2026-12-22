-- Promoting an existing account to platform administrator
-- (docs/architecture/admin-promotion.md). A super admin asks (console role);
-- the account accepts on the main site with its own sign-in and a fresh
-- two-step code (status, decided_at: the only columns the app role may
-- change); the console then creates the administrator (admin_id, linked_at).
-- The row stays after it is decided: an accepted row marks its administrator
-- as promoted (the console asks the account's own code at enrolment and
-- announces every sign-in). New table only, no data changes.
CREATE TABLE IF NOT EXISTS admin_promotions (
    id           uuid PRIMARY KEY DEFAULT uuid_generate_v7(),
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email        varchar(255) NOT NULL,
    role         varchar(20) NOT NULL,
    -- SHA-256 of the single-use link token; the token itself is never stored.
    token_hash   varchar(64) NOT NULL,
    reason       text NOT NULL,
    requested_by uuid REFERENCES admin_users(id) ON DELETE SET NULL,
    status       varchar(16) NOT NULL DEFAULT 'pending',
    admin_id     uuid REFERENCES admin_users(id) ON DELETE SET NULL,
    -- When the console created the administrator. Stays when the
    -- administrator is later removed (admin_id goes NULL), so a removed
    -- administrator is never created again from the same acceptance.
    linked_at    timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    decided_at   timestamptz,
    CONSTRAINT admin_promotions_role CHECK (role IN ('super_admin', 'ops_admin', 'readonly')),
    CONSTRAINT admin_promotions_status CHECK (status IN ('pending', 'accepted', 'declined', 'canceled', 'expired')),
    CONSTRAINT admin_promotions_reason_present CHECK (length(btrim(reason)) > 0),
    CONSTRAINT admin_promotions_decided CHECK ((status = 'pending') = (decided_at IS NULL)),
    CONSTRAINT admin_promotions_linked_accepted CHECK (linked_at IS NULL OR status = 'accepted'),
    CONSTRAINT admin_promotions_token_hash_unique UNIQUE (token_hash)
);

-- At most one open promotion per account.
CREATE UNIQUE INDEX IF NOT EXISTS admin_promotions_one_pending
    ON admin_promotions (user_id) WHERE status = 'pending';
-- "Is this administrator promoted?" on every console sign-in.
CREATE INDEX IF NOT EXISTS admin_promotions_accepted_admin
    ON admin_promotions (admin_id) WHERE status = 'accepted';
-- Accepted promotions the console has not turned into an administrator yet.
CREATE INDEX IF NOT EXISTS admin_promotions_accepted_unlinked
    ON admin_promotions (user_id) WHERE status = 'accepted' AND linked_at IS NULL;
-- The expiry sweep.
CREATE INDEX IF NOT EXISTS admin_promotions_pending_expiry
    ON admin_promotions (expires_at) WHERE status = 'pending';
