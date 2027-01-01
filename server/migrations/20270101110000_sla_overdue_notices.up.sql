-- What each person was last told about findings past their deadline
-- (docs/specs/overdue-notices.md): one row while they have some, removed when
-- they are told none is left.
CREATE TABLE IF NOT EXISTS sla_overdue_notices (
    tenant_id        uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id          uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    told_at          timestamptz NOT NULL,
    newest_breach_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, user_id)
);
