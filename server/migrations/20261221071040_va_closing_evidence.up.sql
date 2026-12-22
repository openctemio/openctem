-- Closing network scanner findings by evidence
-- (docs/architecture/tenable-sc-connector.md, "Closing by evidence").
--
-- va_finding_keys: per finding of a network scanner (Tenable.sc), the machine
-- it was last seen on (address, repository, host id, MACs, names) and its
-- check (plugin, port, type, family, date), recorded at every sighting and
-- mitigated row. It is what the platform remembers when the scanner itself
-- no longer does (license rotation removes hosts from Tenable.sc).
--
-- va_host_checks: one row per scan of one machine, as the scanner reported
-- it (finished, alive, credentials, plugin feed, policy, open ports, the
-- checks it reported). History: rows are never updated.
--
-- va_finding_checks: every evaluation of an open finding against a host
-- check (fixed, still found, not verified with a reason), one row per
-- finding, trigger and host check. History: shown on the finding.
--
-- Live impact: three new empty tables; nothing existing is locked or
-- rewritten. They fill as connector reports arrive.

CREATE TABLE va_finding_keys (
    tenant_id        uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    tool_name        varchar(100) NOT NULL,
    fingerprint      varchar(512) NOT NULL,
    ip               text NOT NULL DEFAULT '',
    repository_id    text NOT NULL DEFAULT '',
    host_uuid        text NOT NULL DEFAULT '',
    macs             text[] NOT NULL DEFAULT ARRAY[]::text[],
    fqdn             text NOT NULL DEFAULT '',
    netbios          text NOT NULL DEFAULT '',
    plugin_id        text NOT NULL DEFAULT '',
    port             integer NOT NULL DEFAULT 0,
    proto            text NOT NULL DEFAULT '',
    plugin_type      text NOT NULL DEFAULT '',
    plugin_family    text NOT NULL DEFAULT '',
    plugin_mod_date  timestamptz,
    source_last_seen timestamptz,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, tool_name, fingerprint),
    CONSTRAINT chk_va_finding_keys_port CHECK (port BETWEEN 0 AND 65535)
);

CREATE INDEX idx_va_finding_keys_ip ON va_finding_keys (tenant_id, tool_name, ip) WHERE ip <> '';
CREATE INDEX idx_va_finding_keys_host ON va_finding_keys (tenant_id, tool_name, host_uuid) WHERE host_uuid <> '';
CREATE INDEX idx_va_finding_keys_fqdn ON va_finding_keys (tenant_id, tool_name, fqdn) WHERE fqdn <> '';
CREATE INDEX idx_va_finding_keys_plugin ON va_finding_keys (tenant_id, tool_name, plugin_id, plugin_mod_date DESC) WHERE plugin_mod_date IS NOT NULL;

COMMENT ON TABLE va_finding_keys IS
    'Network scanner findings: the machine and check of the last sighting, so a later rescan can be tied to the finding.';

CREATE TABLE va_host_checks (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    tool_name       varchar(100) NOT NULL,
    command_id      uuid,
    scan_ref        text NOT NULL DEFAULT '',
    ip              text NOT NULL DEFAULT '',
    repository_id   text NOT NULL DEFAULT '',
    host_uuid       text NOT NULL DEFAULT '',
    macs            text[] NOT NULL DEFAULT ARRAY[]::text[],
    fqdn            text NOT NULL DEFAULT '',
    netbios         text NOT NULL DEFAULT '',
    checked_at      timestamptz NOT NULL,
    completed       boolean NOT NULL DEFAULT false,
    alive           boolean NOT NULL DEFAULT false,
    credential      text NOT NULL DEFAULT 'unknown',
    feed_version    timestamptz,
    policy_ref      text NOT NULL DEFAULT '',
    policy_families text[] NOT NULL DEFAULT ARRAY[]::text[],
    policy_plugins  text[] NOT NULL DEFAULT ARRAY[]::text[],
    policy_complete boolean NOT NULL DEFAULT false,
    open_ports      text[] NOT NULL DEFAULT ARRAY[]::text[],
    found           text[] NOT NULL DEFAULT ARRAY[]::text[],
    found_complete  boolean NOT NULL DEFAULT false,
    created_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_va_host_checks_credential CHECK (credential IN ('yes', 'no', 'failed', 'unknown'))
);

-- One row per scan of one machine: the same report ingested twice adds nothing.
CREATE UNIQUE INDEX uq_va_host_checks_scan ON va_host_checks (tenant_id, tool_name, ip, repository_id, host_uuid, scan_ref, checked_at);
CREATE INDEX idx_va_host_checks_ip ON va_host_checks (tenant_id, tool_name, ip, checked_at DESC) WHERE ip <> '';
CREATE INDEX idx_va_host_checks_host ON va_host_checks (tenant_id, tool_name, host_uuid, checked_at DESC) WHERE host_uuid <> '';
CREATE INDEX idx_va_host_checks_fqdn ON va_host_checks (tenant_id, tool_name, fqdn, checked_at DESC) WHERE fqdn <> '';
CREATE INDEX idx_va_host_checks_command ON va_host_checks (tenant_id, command_id) WHERE command_id IS NOT NULL;

COMMENT ON TABLE va_host_checks IS
    'Network scanner host checks: one scan of one machine (finished, alive, credentials, feed, policy, open ports, reported checks).';

CREATE TABLE va_finding_checks (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id     uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    finding_id    uuid NOT NULL,
    tool_name     varchar(100) NOT NULL,
    host_check_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    checked_at    timestamptz,
    trigger       text NOT NULL,
    result        text NOT NULL,
    reason        text NOT NULL DEFAULT '',
    command_id    uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    created_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT chk_va_finding_checks_result CHECK (result IN ('fixed', 'still_found', 'not_verified')),
    CONSTRAINT chk_va_finding_checks_trigger CHECK (trigger IN ('rescan', 'mitigated'))
);

-- One row per finding, trigger, host check and command (the zero uuid when
-- there is none): evaluating the same evidence again adds nothing.
CREATE UNIQUE INDEX uq_va_finding_checks ON va_finding_checks (tenant_id, finding_id, trigger, host_check_id, command_id);
CREATE INDEX idx_va_finding_checks_finding ON va_finding_checks (tenant_id, finding_id, created_at DESC);

COMMENT ON TABLE va_finding_checks IS
    'Network scanner closing decisions: each evaluation of a finding against a host check, with the reason when it was not closed.';
