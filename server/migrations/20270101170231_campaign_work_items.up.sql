-- Campaign jobs: the work of a campaign that is not a fix task (testing a
-- host, reviewing a design, collecting evidence). A job belongs to exactly one
-- campaign, a test (pentest) or a fix (remediation) campaign of the same
-- organization. See docs/architecture/campaigns.md, "Jobs".
--
-- New, empty tables only. The API need not stop during the upgrade and no
-- data changes.

CREATE TABLE campaign_work_items (
    id                      uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id               uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- The order jobs were added in; the list pages by it.
    seq                     bigint      GENERATED ALWAYS AS IDENTITY,
    pentest_campaign_id     uuid,
    remediation_campaign_id uuid,
    title                   text        NOT NULL,
    description             text        NOT NULL DEFAULT '',
    assignee_user_id        uuid        REFERENCES users (id) ON DELETE SET NULL,
    assignee_group_id       uuid,
    due_date                date,
    state                   text        NOT NULL DEFAULT 'open',
    state_note              text        NOT NULL DEFAULT '',
    result                  text,
    conclusion              text        NOT NULL DEFAULT '',
    done_by                 uuid        REFERENCES users (id) ON DELETE SET NULL,
    done_at                 timestamptz,
    done_via                text        NOT NULL DEFAULT '',
    version                 integer     NOT NULL DEFAULT 1,
    created_by              uuid        REFERENCES users (id) ON DELETE SET NULL,
    created_at              timestamptz NOT NULL DEFAULT now(),
    updated_at              timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_campaign_work_items_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT chk_campaign_work_items_one_campaign
        CHECK (num_nonnulls(pentest_campaign_id, remediation_campaign_id) = 1),
    CONSTRAINT chk_campaign_work_items_one_assignee
        CHECK (num_nonnulls(assignee_user_id, assignee_group_id) <= 1),
    CONSTRAINT chk_campaign_work_items_title
        CHECK (char_length(title) BETWEEN 1 AND 200),
    CONSTRAINT chk_campaign_work_items_text
        CHECK (char_length(description) <= 10000 AND char_length(conclusion) <= 10000
               AND char_length(state_note) <= 10000),
    CONSTRAINT chk_campaign_work_items_state
        CHECK (state IN ('open', 'in_progress', 'done', 'canceled')),
    CONSTRAINT chk_campaign_work_items_result
        CHECK (result IS NULL OR (state = 'done' AND result IN ('full', 'partial', 'not_possible'))),
    -- No ON DELETE: a campaign that holds a job cannot be deleted.
    CONSTRAINT fk_campaign_work_items_pentest
        FOREIGN KEY (tenant_id, pentest_campaign_id) REFERENCES pentest_campaigns (tenant_id, id),
    CONSTRAINT fk_campaign_work_items_remediation
        FOREIGN KEY (tenant_id, remediation_campaign_id) REFERENCES remediation_campaigns (tenant_id, id),
    CONSTRAINT fk_campaign_work_items_group
        FOREIGN KEY (tenant_id, assignee_group_id) REFERENCES groups (tenant_id, id)
        ON DELETE SET NULL (assignee_group_id)
);

CREATE INDEX idx_campaign_work_items_pentest
    ON campaign_work_items (tenant_id, pentest_campaign_id, seq)
    WHERE pentest_campaign_id IS NOT NULL;
CREATE INDEX idx_campaign_work_items_remediation
    ON campaign_work_items (tenant_id, remediation_campaign_id, seq)
    WHERE remediation_campaign_id IS NOT NULL;
CREATE INDEX idx_campaign_work_items_open_user
    ON campaign_work_items (tenant_id, assignee_user_id)
    WHERE state IN ('open', 'in_progress') AND assignee_user_id IS NOT NULL;
CREATE INDEX idx_campaign_work_items_open_group
    ON campaign_work_items (tenant_id, assignee_group_id)
    WHERE state IN ('open', 'in_progress') AND assignee_group_id IS NOT NULL;

-- "Found in": the findings a job led to. A link grants no access to either
-- side. The finding's organization is checked when the link is written.
CREATE TABLE campaign_work_item_findings (
    tenant_id    uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    work_item_id uuid        NOT NULL,
    finding_id   uuid        NOT NULL REFERENCES findings (id) ON DELETE CASCADE,
    linked_by    uuid        REFERENCES users (id) ON DELETE SET NULL,
    linked_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (work_item_id, finding_id),
    CONSTRAINT fk_campaign_work_item_findings_item
        FOREIGN KEY (tenant_id, work_item_id) REFERENCES campaign_work_items (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_campaign_work_item_findings_finding
    ON campaign_work_item_findings (finding_id);

CREATE TABLE campaign_work_item_events (
    id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    uuid        NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    work_item_id uuid        NOT NULL,
    kind         text        NOT NULL,
    actor_id     uuid        REFERENCES users (id) ON DELETE SET NULL,
    actor_type   text        NOT NULL DEFAULT 'user',
    -- Where the request came from (web, or mcp for an AI application).
    via          text        NOT NULL DEFAULT '',
    data         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_campaign_work_item_events_item
        FOREIGN KEY (tenant_id, work_item_id) REFERENCES campaign_work_items (tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_campaign_work_item_events_item
    ON campaign_work_item_events (tenant_id, work_item_id, created_at);
