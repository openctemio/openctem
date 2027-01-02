-- The Changes page's totals per UTC day and kind, for the whole organization
-- (RFC-080, "Totals"). The daily job fills the days before today; today and any
-- day not stored are counted when read. A new empty table: no existing row or
-- table changes.
CREATE TABLE IF NOT EXISTS surface_change_days (
    tenant_id uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    day       date        NOT NULL,
    kind      varchar(48) NOT NULL,
    count     integer     NOT NULL,
    PRIMARY KEY (tenant_id, day, kind)
);
