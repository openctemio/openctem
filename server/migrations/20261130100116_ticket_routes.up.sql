-- Ticket routes (docs/architecture/ticket-routing.md, RFC-160): one ordered
-- table per organization, across every ticketing integration, that decides
-- the site (integration), project and issue type of an issue.
--
-- Live impact: two new, empty tables. Until an organization saves its table
-- (no ticket_route_sets row), the per-integration config.ticketing.routing
-- applies exactly as before; the editor offers those rules as the starting
-- table.

CREATE TABLE IF NOT EXISTS ticket_route_sets (
    tenant_id   uuid        NOT NULL,
    revision    bigint      NOT NULL DEFAULT 1,
    updated_by  uuid,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT pk_ticket_route_sets PRIMARY KEY (tenant_id),
    CONSTRAINT fk_ticket_route_sets_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants (id) ON DELETE CASCADE,
    CONSTRAINT fk_ticket_route_sets_updated_by FOREIGN KEY (updated_by)
        REFERENCES users (id) ON DELETE SET NULL,
    CONSTRAINT chk_ticket_route_sets_revision CHECK (revision > 0)
);

COMMENT ON TABLE ticket_route_sets IS
    'An organization saved its ticket route table; revision guards concurrent edits.';

-- A deleted integration leaves its routes in place with no integration: a
-- finding they match is refused, never sent to the next route's destination.
CREATE TABLE IF NOT EXISTS ticket_routes (
    tenant_id       uuid         NOT NULL,
    id              uuid         NOT NULL,
    position        integer      NOT NULL,
    name            varchar(120) NOT NULL,
    enabled         boolean      NOT NULL DEFAULT true,
    kind            varchar(16)  NOT NULL DEFAULT 'finding',
    mode            varchar(16)  NOT NULL DEFAULT 'suggest',
    restrict_destination boolean NOT NULL DEFAULT false,
    conditions      jsonb        NOT NULL DEFAULT '{}'::jsonb,
    integration_id  uuid,
    project_key     varchar(50)  NOT NULL DEFAULT '',
    issue_type      varchar(255) NOT NULL DEFAULT '',
    issue_type_id   varchar(32)  NOT NULL DEFAULT '',
    created_at      timestamptz  NOT NULL DEFAULT now(),
    updated_at      timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_ticket_routes PRIMARY KEY (tenant_id, id),
    CONSTRAINT uq_ticket_routes_position UNIQUE (tenant_id, position),
    CONSTRAINT fk_ticket_routes_set FOREIGN KEY (tenant_id)
        REFERENCES ticket_route_sets (tenant_id) ON DELETE CASCADE,
    CONSTRAINT fk_ticket_routes_integration_tenant FOREIGN KEY (tenant_id, integration_id)
        REFERENCES integrations (tenant_id, id) ON DELETE SET NULL (integration_id),
    CONSTRAINT chk_ticket_routes_kind CHECK (kind IN ('finding')),
    CONSTRAINT chk_ticket_routes_mode CHECK (mode IN ('suggest', 'never')),
    CONSTRAINT chk_ticket_routes_position CHECK (position >= 0 AND position < 200),
    CONSTRAINT chk_ticket_routes_conditions CHECK (jsonb_typeof(conditions) = 'object')
);

CREATE INDEX IF NOT EXISTS idx_ticket_routes_integration
    ON ticket_routes (tenant_id, integration_id);

COMMENT ON TABLE ticket_routes IS
    'Ordered ticket routes of an organization: conditions -> integration, project, issue type; first enabled match wins.';
