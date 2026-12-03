-- External attack-surface sync (RFC-159): links between an organization and
-- an edge sensor that scans its public scope from the internet. The edge's
-- sealed result pages reach the platform through a mailbox that neither side
-- listens on, carried by one of the organization's own relay sensors.
--
-- Live impact: two new, empty tables and two nullable columns on
-- finding_source_records (no rewrite, no table scan). The stale_reason CHECK
-- is added NOT VALID (catalog change only); edge_links_validate validates it
-- in the next migration with a lock that lets reads and writes go on.

CREATE TABLE edge_links (
    id                  uuid PRIMARY KEY DEFAULT uuid_generate_v7(),
    tenant_id           uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                text NOT NULL CHECK (length(btrim(name)) BETWEEN 1 AND 100),
    -- The random link id of sync-feed/v1 (16 bytes). It is no other id of
    -- the platform; the mailbox only ever sees a hash of it.
    link_id             bytea NOT NULL UNIQUE CHECK (octet_length(link_id) = 16),
    -- A name the relay host maps to its own mailbox settings. Never a URL or
    -- a credential: those stay on the relay host.
    mailbox             text NOT NULL CHECK (mailbox ~ '^[a-z0-9][a-z0-9._-]{0,62}$'),
    relay_sensor_id     uuid NULL REFERENCES sensors(id) ON DELETE SET NULL,
    status              text NOT NULL DEFAULT 'pairing'
                        CHECK (status IN ('pairing', 'awaiting_approval', 'active', 'revoking', 'revoked', 'failed')),

    -- The platform's keys for this link: AES-GCM ciphertext under
    -- APP_ENCRYPTION_KEY (rekey registry), bound to the tenant and the row.
    -- Wiped when the link is revoked or fails. Never returned by the API.
    sign_seed_enc       text NULL CHECK (sign_seed_enc IS NULL OR length(sign_seed_enc) BETWEEN 1 AND 4096),
    decrypt_key_enc     text NULL CHECK (decrypt_key_enc IS NULL OR length(decrypt_key_enc) BETWEEN 1 AND 8192),

    -- Pairing: the keyed hash of the code (the code is shown once), the
    -- sealed offer the relay writes to the mailbox, and its expiry.
    pairing_code_hash   text NULL,
    offer_name          text NULL CHECK (offer_name IS NULL OR offer_name ~ '^p/[0-9a-f]{32}$'),
    offer_object        bytea NULL CHECK (offer_object IS NULL OR octet_length(offer_object) <= 65536),
    offer_expires_at    timestamptz NULL,
    offer_delivered     boolean NOT NULL DEFAULT false,

    -- The edge's hello, held until a person compares the check and approves.
    hello_sign_pub      bytea NULL CHECK (hello_sign_pub IS NULL OR octet_length(hello_sign_pub) = 32),
    hello_enc_pub       bytea NULL CHECK (hello_enc_pub IS NULL OR octet_length(hello_enc_pub) <= 4096),
    hello_check         text NULL CHECK (hello_check IS NULL OR hello_check ~ '^[0-9]{4}-[0-9]{4}-[0-9]{4}$'),
    hello_version       text NULL CHECK (hello_version IS NULL OR length(hello_version) <= 64),
    hello_received_at   timestamptz NULL,

    -- The edge's keys, pinned at approval.
    edge_sign_pub       bytea NULL CHECK (edge_sign_pub IS NULL OR octet_length(edge_sign_pub) = 32),
    edge_enc_pub        bytea NULL CHECK (edge_enc_pub IS NULL OR octet_length(edge_enc_pub) <= 4096),
    approved_at         timestamptz NULL,
    approved_by         uuid NULL REFERENCES users(id) ON DELETE SET NULL,

    -- Scope documents the platform wrote (its own stream to the edge).
    scope_seq           bigint NOT NULL DEFAULT 0 CHECK (scope_seq >= 0),
    scope_digest        bytea NULL CHECK (scope_digest IS NULL OR octet_length(scope_digest) = 32),
    scope_issued_at     timestamptz NULL,
    scope_body_hash     bytea NULL,
    scope_ack_seq       bigint NOT NULL DEFAULT 0,
    scope_resync        boolean NOT NULL DEFAULT false,
    scope_expires_at    timestamptz NULL,
    -- What the scope builder left out, and why (never sent to the edge).
    scope_dropped       jsonb NOT NULL DEFAULT '[]'::jsonb,
    scope_counts        jsonb NOT NULL DEFAULT '{}'::jsonb,
    -- The sealed scope document waiting for the relay to write it.
    pending_scope_name  text NULL,
    pending_scope       bytea NULL CHECK (pending_scope IS NULL OR octet_length(pending_scope) <= 8400000),
    pending_attempts    integer NOT NULL DEFAULT 0,

    -- Pages the platform applied (the edge's stream).
    page_seq            bigint NOT NULL DEFAULT 0 CHECK (page_seq >= 0),
    page_digest         bytea NULL CHECK (page_digest IS NULL OR octet_length(page_digest) = 32),
    page_issued_at      timestamptz NULL,
    index_first         bigint NULL,
    index_last          bigint NULL,
    index_issued_at     timestamptz NULL,
    resync              boolean NOT NULL DEFAULT false,
    snapshot_id         text NULL,
    snapshot_started_at timestamptz NULL,

    -- Orchestration: at most one open command per link; next_sync_at is
    -- claimed with a compare-and-set so two servers never both queue one.
    open_command_id     uuid NULL,
    next_sync_at        timestamptz NULL,
    last_pull_at        timestamptz NULL,
    last_error          text NULL CHECK (last_error IS NULL OR last_error ~ '^[a-z_]{1,64}$'),
    last_error_at       timestamptz NULL,
    pages_total         bigint NOT NULL DEFAULT 0,
    reports_total       bigint NOT NULL DEFAULT 0,
    dropped_counts      jsonb NOT NULL DEFAULT '{}'::jsonb,

    created_by          uuid NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    -- Optimistic concurrency: every full-row write checks and bumps it, so a
    -- slow pass can never overwrite a revoke or an approval made meanwhile.
    version             bigint NOT NULL DEFAULT 0,
    revoked_at          timestamptz NULL
);

CREATE INDEX idx_edge_links_tenant ON edge_links (tenant_id, created_at);
CREATE UNIQUE INDEX uq_edge_links_tenant_name ON edge_links (tenant_id, lower(name))
    WHERE status NOT IN ('revoked', 'failed');
CREATE INDEX idx_edge_links_due ON edge_links (next_sync_at)
    WHERE status IN ('pairing', 'awaiting_approval', 'active', 'revoking');
CREATE INDEX idx_edge_links_open_command ON edge_links (tenant_id, open_command_id)
    WHERE open_command_id IS NOT NULL;

COMMENT ON TABLE edge_links IS
    'Links between an organization and an external edge sensor (RFC-159). The tenant comes from the row only.';
COMMENT ON COLUMN edge_links.sign_seed_enc IS
    'AES-GCM ciphertext (base64, APP_ENCRYPTION_KEY, in the rekey registry) of the platform''s Ed25519 seed for this link; opens only for its own tenant and row; never returned by the API.';
COMMENT ON COLUMN edge_links.decrypt_key_enc IS
    'AES-GCM ciphertext (base64, APP_ENCRYPTION_KEY, in the rekey registry) of the platform''s HPKE decryption key for this link; opens only for its own tenant and row; never returned by the API.';

-- Sealed objects the relay sensor uploads for one open command, held until
-- the command completes and the platform opens them. Bounded per command by
-- the service; deleted once processed.
CREATE TABLE edge_sync_objects (
    id          uuid PRIMARY KEY DEFAULT uuid_generate_v7(),
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    link_id     uuid NOT NULL REFERENCES edge_links(id) ON DELETE CASCADE,
    command_id  uuid NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('page', 'index', 'hello')),
    seq         bigint NOT NULL CHECK (seq > 0),
    data        bytea NOT NULL CHECK (octet_length(data) BETWEEN 1 AND 8400000),
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, command_id, kind, seq)
);

CREATE INDEX idx_edge_sync_objects_link ON edge_sync_objects (tenant_id, link_id, command_id);

COMMENT ON TABLE edge_sync_objects IS
    'Sealed sync-feed objects a relay sensor uploaded for an open edge_sync command (RFC-159); opaque until the platform opens them; deleted after processing.';

-- An edge's source record of a finding goes stale when the edge stops
-- seeing it ("gone", or absent from a complete snapshot). Only that source
-- record: the finding and every other source's record are untouched, and
-- nothing is resolved. A new sighting clears it.
ALTER TABLE finding_source_records ADD COLUMN stale_at timestamptz NULL;
ALTER TABLE finding_source_records ADD COLUMN stale_reason text NULL;
ALTER TABLE finding_source_records ADD CONSTRAINT chk_finding_source_records_stale_reason
    CHECK (stale_reason IS NULL OR stale_reason IN ('not_seen', 'out_of_scope')) NOT VALID;

COMMENT ON COLUMN finding_source_records.stale_at IS
    'When this source stopped seeing the finding (edge sources, RFC-159); NULL while it still sees it. Never resolves the finding.';
