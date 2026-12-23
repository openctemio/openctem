-- Changes from Jira without a webhook
-- (docs/specs/jira-changes-without-webhook.md).
--
-- ticketing_sync_settings holds a connection's switches. The first one,
-- finding_follows_ticket, says whether a move of a linked ticket reaches its
-- findings, by webhook or by asking Jira. No row means off.
--
-- Upgrade: a connection with an inbound webhook secret receives changes today
-- and starts on; every other one starts off.
--
-- Live impact: four new tables; integrations is read once (a small table) and
-- no existing row changes.

CREATE TABLE IF NOT EXISTS ticketing_sync_settings (
    tenant_id              uuid        NOT NULL,
    integration_id         uuid        NOT NULL,
    finding_follows_ticket boolean     NOT NULL DEFAULT false,
    updated_by             uuid,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_ticketing_sync_settings PRIMARY KEY (tenant_id, integration_id),
    CONSTRAINT fk_ticketing_sync_settings_integration_tenant FOREIGN KEY (tenant_id, integration_id)
        REFERENCES integrations (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_ticketing_sync_settings_updated_by FOREIGN KEY (updated_by)
        REFERENCES users (id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_ticketing_sync_settings_updated_by
    ON ticketing_sync_settings (updated_by) WHERE updated_by IS NOT NULL;
COMMENT ON TABLE ticketing_sync_settings IS
    'Switches of one tracker connection; no row means off.';

-- Where reading a connection's changes stands: started_at is when the switch
-- was turned on (our clock), read_from the place per project (the tracker's
-- clock), lease_* the replica that reads now.
CREATE TABLE IF NOT EXISTS jira_change_reads (
    tenant_id               uuid         NOT NULL,
    integration_id          uuid         NOT NULL,
    started_at              timestamptz  NOT NULL DEFAULT now(),
    read_from               jsonb        NOT NULL DEFAULT '{}'::jsonb,
    own_account             varchar(128) NOT NULL DEFAULT '',
    next_run_at             timestamptz  NOT NULL DEFAULT now(),
    wait_until              timestamptz,
    lease_token             uuid,
    lease_until             timestamptz,
    last_run_at             timestamptz,
    last_success_at         timestamptz,
    failures                integer      NOT NULL DEFAULT 0,
    problem                 varchar(32)  NOT NULL DEFAULT '',
    problem_project         varchar(64)  NOT NULL DEFAULT '',
    last_message_at         timestamptz,
    last_ignored_message_at timestamptz,
    CONSTRAINT pk_jira_change_reads PRIMARY KEY (tenant_id, integration_id),
    CONSTRAINT fk_jira_change_reads_integration_tenant FOREIGN KEY (tenant_id, integration_id)
        REFERENCES integrations (tenant_id, id) ON DELETE CASCADE
);
COMMENT ON TABLE jira_change_reads IS
    'Reading state of the changes of one Jira connection: place, lease, last success and problem.';

-- History entries, comments and tickets already handled, by Jira's own id.
CREATE TABLE IF NOT EXISTS jira_change_entries (
    tenant_id      uuid         NOT NULL,
    integration_id uuid         NOT NULL,
    issue_id       varchar(64)  NOT NULL,
    kind           varchar(16)  NOT NULL,
    entry_id       varchar(160) NOT NULL,
    entry_at       timestamptz  NOT NULL,
    handled_at     timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_jira_change_entries PRIMARY KEY (tenant_id, integration_id, issue_id, kind, entry_id),
    CONSTRAINT fk_jira_change_entries_integration_tenant FOREIGN KEY (tenant_id, integration_id)
        REFERENCES integrations (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_jira_change_entries_kind CHECK (kind IN ('move', 'field', 'comment', 'comments_read'))
);
CREATE INDEX IF NOT EXISTS idx_jira_change_entries_handled_at
    ON jira_change_entries (handled_at);
COMMENT ON TABLE jira_change_entries IS
    'Jira changes already handled, by the webhook or by reading (idempotency keys, kept 30 days).';

-- Moves the platform itself makes on tickets, so their history entries are
-- told apart from a person's, also when both use the same account.
CREATE TABLE IF NOT EXISTS jira_own_moves (
    id             uuid         NOT NULL DEFAULT uuid_generate_v7(),
    tenant_id      uuid         NOT NULL,
    integration_id uuid         NOT NULL,
    issue_key      varchar(64)  NOT NULL,
    from_status_id varchar(64)  NOT NULL DEFAULT '',
    from_status    varchar(128) NOT NULL DEFAULT '',
    to_status_id   varchar(64)  NOT NULL DEFAULT '',
    to_status      varchar(128) NOT NULL DEFAULT '',
    created_at     timestamptz  NOT NULL DEFAULT now(),
    confirmed_at   timestamptz,
    entry_id       varchar(160),
    CONSTRAINT pk_jira_own_moves PRIMARY KEY (id),
    CONSTRAINT fk_jira_own_moves_integration_tenant FOREIGN KEY (tenant_id, integration_id)
        REFERENCES integrations (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT chk_jira_own_moves_target CHECK (to_status_id <> '' OR to_status <> '')
);
CREATE INDEX IF NOT EXISTS idx_jira_own_moves_issue
    ON jira_own_moves (tenant_id, integration_id, issue_key, created_at);
CREATE INDEX IF NOT EXISTS idx_jira_own_moves_created_at
    ON jira_own_moves (created_at);
CREATE INDEX IF NOT EXISTS idx_jira_own_moves_entry
    ON jira_own_moves (tenant_id, integration_id, entry_id) WHERE entry_id IS NOT NULL;
COMMENT ON TABLE jira_own_moves IS
    'Ticket moves made by the platform; each is matched to one Jira history entry.';

INSERT INTO ticketing_sync_settings (tenant_id, integration_id, finding_follows_ticket)
SELECT tenant_id, id, true
FROM integrations
WHERE provider = 'jira' AND COALESCE(metadata ->> 'webhook_secret_encrypted', '') <> ''
ON CONFLICT DO NOTHING;

-- The first rounds are spread over one interval.
INSERT INTO jira_change_reads (tenant_id, integration_id, next_run_at)
SELECT tenant_id, integration_id, now() + random() * interval '2 minutes' FROM ticketing_sync_settings WHERE finding_follows_ticket
ON CONFLICT DO NOTHING;

-- Row policies in shadow mode, like the other tenant tables.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['ticketing_sync_settings', 'jira_change_reads', 'jira_change_entries', 'jira_own_moves'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_tenant_isolation', t);
        EXECUTE format('CREATE POLICY %I ON %I
            USING ((tenant_id = (NULLIF(current_setting(''app.current_tenant_id'', true), ''''))::uuid)
                OR (current_setting(''app.is_platform_admin'', true) = ''true''))', t || '_tenant_isolation', t);
    END LOOP;
END;
$$;
