-- Trust requests (RFC-058 §6): a host's request names a domain, and the host
-- sees that domain, not the other organization, until the other organization
-- accepts. A request whose domain no organization holds (or that the other
-- organization declined) stays on the host's list as a request with no home
-- (home_tenant_id NULL), so every request looks the same to the host.
ALTER TABLE tenant_trusts ALTER COLUMN home_tenant_id DROP NOT NULL;

-- The domain the host asked for, normalized (NULL on trusts made before this
-- column existed).
ALTER TABLE tenant_trusts ADD COLUMN home_domain text NULL;

CREATE UNIQUE INDEX uq_tenant_trusts_host_domain
    ON tenant_trusts (host_tenant_id, home_domain)
    WHERE home_domain IS NOT NULL;

-- A request with no home is never active and always names its domain.
ALTER TABLE tenant_trusts ADD CONSTRAINT chk_tenant_trusts_no_home
    CHECK (home_tenant_id IS NOT NULL OR (status = 'requested' AND home_domain IS NOT NULL));

COMMENT ON COLUMN tenant_trusts.home_tenant_id IS
    'The home organization; NULL for a request no organization can see (unknown domain or declined).';
COMMENT ON COLUMN tenant_trusts.home_domain IS
    'The domain the host asked for; the host sees it instead of the home organization until the home accepts.';

-- One row per trust request a host made, kept 30 days. It counts the host's
-- requests per day (a withdrawn request still counts) and records whether the
-- home organization was told, so asking again does not tell it again within
-- a quiet period. Written only inside the request transaction.
CREATE TABLE tenant_trust_request_log (
    id             uuid PRIMARY KEY DEFAULT uuid_generate_v7(),
    host_tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    home_tenant_id uuid NULL REFERENCES tenants(id) ON DELETE CASCADE,
    notified       boolean NOT NULL DEFAULT false,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_tenant_trust_request_log_host
    ON tenant_trust_request_log (host_tenant_id, created_at);
CREATE INDEX idx_tenant_trust_request_log_notified
    ON tenant_trust_request_log (host_tenant_id, home_tenant_id, created_at)
    WHERE notified;

COMMENT ON TABLE tenant_trust_request_log IS
    'Trust requests per host (RFC-058): daily limit and the quiet period for telling the home organization.';
