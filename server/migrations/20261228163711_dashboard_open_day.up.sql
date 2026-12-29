-- Daily snapshot of the open findings (docs/specs/dashboard-daily-snapshot.md).
--
-- dash_asset_day derives the past from what a finding looks like today, so a
-- changed priority, owner or service redraws it. These rows are written on
-- their day and stay as written.
--
-- Live impact: one new empty table with its indexes. No existing row, table or
-- function changes, and no past day is filled in.

CREATE TABLE IF NOT EXISTS dash_open_day (
    tenant_id         uuid        NOT NULL,
    day               date        NOT NULL,
    subject_kind      varchar(24) NOT NULL,
    subject_id        uuid        NOT NULL,
    priority_class    varchar(4)  NOT NULL,
    open_count        integer     NOT NULL,
    overdue           integer     NOT NULL,
    no_deadline       integer     NOT NULL,
    reachable         integer     NOT NULL,
    kev               integer     NOT NULL,
    oldest_open_days  integer,
    assets            integer     NOT NULL,
    assets_with_owner integer     NOT NULL,
    taken_at          timestamptz NOT NULL,
    CONSTRAINT pk_dash_open_day PRIMARY KEY (tenant_id, day, subject_kind, subject_id, priority_class),
    CONSTRAINT fk_dash_open_day_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT chk_dash_open_day_subject CHECK (
        CASE WHEN subject_kind IN ('business_service', 'business_unit')
                 THEN subject_id <> '00000000-0000-0000-0000-000000000000'
             WHEN subject_kind IN ('organization', 'no_business_service', 'no_business_unit')
                 THEN subject_id = '00000000-0000-0000-0000-000000000000'
             ELSE false END),
    CONSTRAINT chk_dash_open_day_priority CHECK (priority_class IN ('P0', 'P1', 'P2', 'P3', 'none')),
    CONSTRAINT chk_dash_open_day_counts CHECK (overdue >= 0 AND no_deadline >= 0 AND overdue + no_deadline <= open_count
        AND reachable BETWEEN 0 AND open_count AND kev BETWEEN 0 AND open_count
        AND assets_with_owner BETWEEN 0 AND assets AND oldest_open_days >= 0)
);

COMMENT ON TABLE dash_open_day IS
    'Dashboard daily snapshot: per tenant, UTC day, subject and priority class, the open findings as counted on that day. A past day is never computed again; a day nobody wrote is absent. Subjects overlap (an asset can be in several services): never add subjects up. Rows before dash_history_start() are removed.';
COMMENT ON COLUMN dash_open_day.subject_kind IS
    'organization, business_service, business_unit, or no_business_service / no_business_unit: what is in none of them (findings without an asset included).';
COMMENT ON COLUMN dash_open_day.subject_id IS
    'The service or unit; the all-zero id for the other kinds. No foreign key: the history of a deleted service or unit stays.';
COMMENT ON COLUMN dash_open_day.oldest_open_days IS
    'Whole days since the first detection of the oldest open finding; NULL when none is open.';
COMMENT ON COLUMN dash_open_day.assets IS
    'Assets of the subject, whatever their findings: the same on each priority row of the subject, never add them up.';
COMMENT ON COLUMN dash_open_day.assets_with_owner IS
    'Those of assets with a primary or secondary owner, a user or a group; stakeholder and informed contacts do not count. The same on each priority row of the subject.';
COMMENT ON COLUMN dash_open_day.taken_at IS
    'When the figures were counted, inside the day.';

-- The history of one subject.
CREATE INDEX IF NOT EXISTS idx_dash_open_day_subject ON dash_open_day (tenant_id, subject_kind, subject_id, day);

-- Row-level security policy in shadow mode, like the other tenant tables.
DROP POLICY IF EXISTS dash_open_day_tenant_isolation ON dash_open_day;
CREATE POLICY dash_open_day_tenant_isolation ON dash_open_day
    USING ((tenant_id = (NULLIF(current_setting('app.current_tenant_id', true), ''))::uuid)
        OR (current_setting('app.is_platform_admin', true) = 'true'));
