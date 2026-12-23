-- Personal e-mail about one's own work (docs/specs/personal-email.md).
-- Additive. The queue holds ids and the kind of event, never a title.

-- Whether an organization sends it, and since when. No row means off: the
-- organizations that exist now stay off until an administrator turns it on.
CREATE TABLE IF NOT EXISTS work_email_settings (
    tenant_id  uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    -- NULL: off. Only events after this time are e-mailed.
    enabled_at timestamptz,
    -- The administrators' one-time notice was acted on or dismissed.
    notice_done_at timestamptz,
    updated_by uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE work_email_settings IS 'Personal e-mail per organization: enabled_at NULL or no row = off; only events after enabled_at are sent.';

-- An organization created from now on starts with it on.
CREATE OR REPLACE FUNCTION work_email_on_for_new_tenant() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO work_email_settings (tenant_id, enabled_at, notice_done_at) VALUES (NEW.id, now(), now())
    ON CONFLICT (tenant_id) DO NOTHING;
    RETURN NULL;
END;
$$;
DROP TRIGGER IF EXISTS trg_tenants_work_email ON tenants;
CREATE TRIGGER trg_tenants_work_email AFTER INSERT ON tenants
    FOR EACH ROW EXECUTE FUNCTION work_email_on_for_new_tenant();

ALTER TABLE notification_preferences ADD COLUMN IF NOT EXISTS work_email boolean NOT NULL DEFAULT true;
COMMENT ON COLUMN notification_preferences.work_email IS 'The person''s switch for e-mail about their own work.';

CREATE TABLE IF NOT EXISTS work_email_queue (
    id          uuid PRIMARY KEY DEFAULT uuid_generate_v7(),
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        text NOT NULL,
    item_kind   text NOT NULL CHECK (item_kind IN ('finding', 'task')),
    item_id     uuid NOT NULL,
    notification_type text NOT NULL,
    severity    text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    -- NULL: waiting. Set when handed to a sender (sent or left out).
    done_at     timestamptz,
    attempts    smallint NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_work_email_queue_waiting
    ON work_email_queue (tenant_id, user_id, kind, item_id) WHERE done_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_work_email_queue_waiting
    ON work_email_queue (created_at) INCLUDE (tenant_id, user_id) WHERE done_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_work_email_queue_done ON work_email_queue (done_at) WHERE done_at IS NOT NULL;
-- Deleting an account or an organization finds its rows by these.
CREATE INDEX IF NOT EXISTS idx_work_email_queue_user ON work_email_queue (user_id);
CREATE INDEX IF NOT EXISTS idx_work_email_queue_tenant ON work_email_queue (tenant_id);

-- One row per e-mail, for the limits (30 minutes apart, 8 in 24 hours).
CREATE TABLE IF NOT EXISTS work_email_sends (
    id        uuid PRIMARY KEY DEFAULT uuid_generate_v7(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id   uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sent_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_work_email_sends_person ON work_email_sends (tenant_id, user_id, sent_at DESC);
CREATE INDEX IF NOT EXISTS idx_work_email_sends_user ON work_email_sends (user_id);
CREATE INDEX IF NOT EXISTS idx_work_email_sends_sent_at ON work_email_sends (sent_at);

-- A deadline notice given to a person, once per SLA clock of a finding.
CREATE TABLE IF NOT EXISTS work_email_due_sent (
    tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind       text NOT NULL CHECK (kind IN ('due_soon', 'overdue')),
    clock      timestamptz NOT NULL,
    PRIMARY KEY (finding_id, user_id, kind, clock)
);
CREATE INDEX IF NOT EXISTS idx_work_email_due_sent_tenant ON work_email_due_sent (tenant_id);
CREATE INDEX IF NOT EXISTS idx_work_email_due_sent_user ON work_email_due_sent (user_id);

-- Row-level security policies in shadow mode, like the other tenant tables.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['work_email_settings', 'work_email_queue', 'work_email_sends', 'work_email_due_sent'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_tenant_isolation', t);
        EXECUTE format($p$CREATE POLICY %I ON %I
            USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
                OR (current_setting('app.is_platform_admin', true) = 'true'))$p$, t || '_tenant_isolation', t);
    END LOOP;
END;
$$;
