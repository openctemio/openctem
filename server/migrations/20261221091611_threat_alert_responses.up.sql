-- Threat alert responses (docs/architecture/emerging-threat-alerts.md,
-- "Start response"): the one response of an alert, so a second click shows
-- the work that exists instead of making more. A response is a remediation
-- campaign with one task per owner, or a single task when one owner has all
-- the findings. Every task of a response shares one remediation action
-- (action_id), which is how later matches find their owner's task.
--
-- Live impact: a new, empty table; no backfill, no lock on existing tables
-- beyond the foreign key checks.

CREATE TABLE IF NOT EXISTS threat_alert_responses (
    tenant_id     UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    alert_id      UUID NOT NULL,
    -- starting: claimed by a request that is creating the work; done: the
    -- work exists. A starting row older than a few minutes is stale (the
    -- request died) and may be claimed again.
    state         TEXT NOT NULL DEFAULT 'starting' CHECK (state IN ('starting', 'done')),
    mode          TEXT NOT NULL DEFAULT '' CHECK (mode IN ('', 'campaign', 'task')),
    campaign_id   UUID,
    action_id     UUID,
    first_task_id UUID,
    due_at        TIMESTAMPTZ,
    -- Later matches of the alert join their owner's task. On only when the
    -- person who started it sees every asset of the organization.
    auto_join     BOOLEAN NOT NULL DEFAULT false,
    created_by    UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_joined_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, alert_id),
    CONSTRAINT fk_threat_alert_responses_alert FOREIGN KEY (tenant_id, alert_id)
        REFERENCES threat_alerts (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fk_threat_alert_responses_campaign FOREIGN KEY (tenant_id, campaign_id)
        REFERENCES remediation_campaigns (tenant_id, id) ON DELETE SET NULL (campaign_id),
    CONSTRAINT fk_threat_alert_responses_action FOREIGN KEY (tenant_id, action_id)
        REFERENCES remediation_actions (tenant_id, id) ON DELETE SET NULL (action_id),
    CONSTRAINT fk_threat_alert_responses_task FOREIGN KEY (tenant_id, first_task_id)
        REFERENCES remediation_tasks (tenant_id, id) ON DELETE SET NULL (first_task_id)
);

-- The auto-join pass reads the done responses with auto-join on, oldest
-- pass first.
CREATE INDEX IF NOT EXISTS idx_threat_alert_responses_auto_join
    ON threat_alert_responses (last_joined_at NULLS FIRST)
    WHERE auto_join AND state = 'done';

CREATE INDEX IF NOT EXISTS idx_threat_alert_responses_created_by
    ON threat_alert_responses (created_by) WHERE created_by IS NOT NULL;
