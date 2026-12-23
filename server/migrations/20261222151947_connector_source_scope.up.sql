-- What a scanner connector's source is set to scan
-- (docs/architecture/tenable-sc-connector.md, "Configured scope").
--
-- connector_scope_parts: the parts of one pull, staged under its command
-- until every part arrived; applied in one transaction, then removed.
--
-- connector_scope_objects: scan definitions, asset lists, repositories and
-- scan zones of one integration, with their entries as the source spells
-- them. Never deleted by a pull: an object a complete read no longer lists
-- gets gone_at.
--
-- Live impact: two new empty tables; nothing existing is locked or
-- rewritten. They fill once a connector reports a configured scope.

CREATE TABLE connector_scope_parts (
    tenant_id  uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    command_id uuid NOT NULL,
    part       integer NOT NULL,
    parts      integer NOT NULL,
    payload    jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, command_id, part),
    CONSTRAINT chk_connector_scope_parts_number CHECK (part BETWEEN 1 AND parts)
);

CREATE INDEX idx_connector_scope_parts_created ON connector_scope_parts (tenant_id, created_at);

COMMENT ON TABLE connector_scope_parts IS
    'Parts of a connector''s configured scope waiting until all of them arrived.';

CREATE TABLE connector_scope_objects (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    integration_id uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    kind           text NOT NULL,
    source_id      text NOT NULL,
    name           text NOT NULL DEFAULT '',
    source_type    text NOT NULL DEFAULT '',
    ranges         text[] NOT NULL DEFAULT ARRAY[]::text[],
    names          text[] NOT NULL DEFAULT ARRAY[]::text[],
    definition     text NOT NULL DEFAULT '',
    asset_list_ids text[] NOT NULL DEFAULT ARRAY[]::text[],
    policy_id      text NOT NULL DEFAULT '',
    repository_id  text NOT NULL DEFAULT '',
    zone_id        text NOT NULL DEFAULT '',
    schedule       text NOT NULL DEFAULT '',
    last_run_at    timestamptz,
    incomplete     boolean NOT NULL DEFAULT false,
    first_seen_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    gone_at        timestamptz,
    CONSTRAINT chk_connector_scope_objects_kind CHECK (kind IN ('scan', 'asset_list', 'repository', 'scan_zone'))
);

CREATE UNIQUE INDEX uq_connector_scope_objects_source ON connector_scope_objects (tenant_id, integration_id, kind, source_id);
CREATE INDEX idx_connector_scope_objects_integration ON connector_scope_objects (integration_id);

COMMENT ON TABLE connector_scope_objects IS
    'What a scanner connector''s source is set to scan. Never an authorization to scan, never proof of a scan.';
