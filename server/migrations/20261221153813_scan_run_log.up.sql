-- Scan run log (docs/architecture/scan-run-log.md): what each scan task sent
-- to each host (requests, connections, first and last request, response
-- classes) and which checks it ran, from the result metadata member
-- "run_log", plus how the traffic left (direct from the address the platform
-- saw the sensor at, or through the proxy endpoints it handed the job). It
-- answers "was this traffic ours?" for a host or an address and a time window.
--
-- No foreign key to commands: archiving old commands must never remove a
-- run log (kept 400 days, then moved to history, never deleted). An
-- organization's deletion removes its rows.
--
-- Live impact: two new empty tables; nothing to backfill, no lock on an
-- existing table. The API does not need to stop.
CREATE TABLE scan_run_logs (
    tenant_id      uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    command_id     uuid NOT NULL,
    scan_run_id    uuid,
    step_key       text NOT NULL DEFAULT '',
    sensor_id      uuid,
    about_finding  boolean NOT NULL DEFAULT false,
    tool           text NOT NULL DEFAULT '',
    tool_version   text NOT NULL DEFAULT '',
    egress_via     text NOT NULL CHECK (egress_via IN ('direct', 'proxy', 'shared', 'unknown')),
    seen_ip        inet,
    endpoint_ids   uuid[] NOT NULL DEFAULT '{}',
    checks         text[] NOT NULL DEFAULT '{}',
    checks_total   integer NOT NULL DEFAULT 0 CHECK (checks_total >= 0),
    hosts_total    integer NOT NULL DEFAULT 0 CHECK (hosts_total >= 0),
    started_at     timestamptz,
    completed_at   timestamptz NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, command_id),
    CONSTRAINT chk_scan_run_logs_seen_ip_host CHECK (seen_ip IS NULL OR masklen(seen_ip) = CASE WHEN family(seen_ip) = 4 THEN 32 ELSE 128 END),
    CONSTRAINT chk_scan_run_logs_checks CHECK (cardinality(checks) <= 5000),
    CONSTRAINT chk_scan_run_logs_endpoints CHECK (cardinality(endpoint_ids) <= 64)
);
CREATE INDEX idx_scan_run_logs_run ON scan_run_logs (tenant_id, scan_run_id) WHERE scan_run_id IS NOT NULL;
CREATE INDEX idx_scan_run_logs_seen_ip ON scan_run_logs (tenant_id, seen_ip, completed_at DESC) WHERE seen_ip IS NOT NULL;
CREATE INDEX idx_scan_run_logs_endpoints ON scan_run_logs USING gin (endpoint_ids) WHERE cardinality(endpoint_ids) > 0;
CREATE INDEX idx_scan_run_logs_created ON scan_run_logs (created_at);

CREATE TABLE scan_run_log_hosts (
    tenant_id        uuid NOT NULL,
    command_id       uuid NOT NULL,
    host             text NOT NULL CHECK (host <> '' AND char_length(host) <= 256),
    addrs            inet[] NOT NULL DEFAULT '{}',
    requests         bigint NOT NULL DEFAULT 0 CHECK (requests >= 0),
    connections      bigint NOT NULL DEFAULT 0 CHECK (connections >= 0),
    first_at         timestamptz NOT NULL,
    last_at          timestamptz NOT NULL,
    status_2xx       bigint NOT NULL DEFAULT 0,
    status_3xx       bigint NOT NULL DEFAULT 0,
    status_4xx       bigint NOT NULL DEFAULT 0,
    status_5xx       bigint NOT NULL DEFAULT 0,
    status_error     bigint NOT NULL DEFAULT 0,
    checks_total     integer NOT NULL DEFAULT 0 CHECK (checks_total >= 0),
    outside_targets  boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, command_id, host),
    CONSTRAINT fk_scan_run_log_hosts_log FOREIGN KEY (tenant_id, command_id)
        REFERENCES scan_run_logs (tenant_id, command_id) ON DELETE CASCADE,
    CONSTRAINT chk_scan_run_log_hosts_times CHECK (last_at >= first_at),
    CONSTRAINT chk_scan_run_log_hosts_addrs CHECK (cardinality(addrs) <= 16)
);
CREATE INDEX idx_scan_run_log_hosts_host ON scan_run_log_hosts (tenant_id, host, last_at DESC);
CREATE INDEX idx_scan_run_log_hosts_addrs ON scan_run_log_hosts USING gin (addrs);

COMMENT ON TABLE scan_run_logs IS 'Per scan task: tool, checks and how its traffic left (platform-observed address or handed proxy endpoints); sensor-supplied counts, bounded.';
COMMENT ON TABLE scan_run_log_hosts IS 'Per scan task and host: requests, connections, first and last request, response classes; sensor-supplied, bounded.';
