-- Access review: an owner or administrator looks at what each person, machine
-- account and unowned key of the organization can do and see, keeps what is
-- still needed, and freezes the result. The review only records. It changes
-- nobody's access, and nothing is removed when a row is left unchecked.

CREATE TABLE IF NOT EXISTS access_reviews (
    id          uuid PRIMARY KEY DEFAULT public.uuid_generate_v7(),
    tenant_id   uuid        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    status      text        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'finished')),
    started_by  uuid        NULL REFERENCES users(id) ON DELETE SET NULL,
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_by uuid        NULL REFERENCES users(id) ON DELETE SET NULL,
    finished_at timestamptz NULL,
    result_hash text        NULL,
    UNIQUE (id, tenant_id)
);
-- One open review per organization.
CREATE UNIQUE INDEX IF NOT EXISTS uq_access_reviews_open ON access_reviews (tenant_id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_access_reviews_finished ON access_reviews (tenant_id, finished_at DESC) WHERE status = 'finished';
COMMENT ON TABLE access_reviews IS 'One access review of an organization. A finished review is read only.';

CREATE TABLE IF NOT EXISTS access_review_items (
    id          uuid PRIMARY KEY DEFAULT public.uuid_generate_v7(),
    tenant_id   uuid        NOT NULL,
    review_id   uuid        NOT NULL,
    kind        text        NOT NULL CHECK (kind IN ('person', 'machine', 'key')),
    -- The account (person, machine) or the key the row is about. No foreign
    -- key: the record stays when the subject is gone.
    subject_id  uuid        NOT NULL,
    user_id     uuid        NULL REFERENCES users(id) ON DELETE SET NULL,
    member_id   uuid        NULL REFERENCES tenant_members(id) ON DELETE SET NULL,
    api_key_id  uuid        NULL REFERENCES api_keys(id) ON DELETE SET NULL,
    name        text        NOT NULL DEFAULT '',
    email       text        NOT NULL DEFAULT '',
    to_check    boolean     NOT NULL DEFAULT false,
    flags       text[]      NOT NULL DEFAULT '{}',
    -- access_version and the access it was computed from, as last recorded.
    version     text        NOT NULL,
    snapshot    jsonb       NOT NULL,
    -- Readable copy of what the subject could do and see.
    can         jsonb       NOT NULL DEFAULT '[]'::jsonb,
    sees        jsonb       NULL,
    decision    text        NOT NULL DEFAULT 'pending'
                CHECK (decision IN ('pending', 'keep', 'changed', 'removed', 'not_checked')),
    decided_by  uuid        NULL REFERENCES users(id) ON DELETE SET NULL,
    decided_at  timestamptz NULL,
    FOREIGN KEY (review_id, tenant_id) REFERENCES access_reviews (id, tenant_id) ON DELETE CASCADE,
    UNIQUE (review_id, subject_id)
);
CREATE INDEX IF NOT EXISTS idx_access_review_items_page ON access_review_items (tenant_id, review_id, to_check, subject_id);
CREATE INDEX IF NOT EXISTS idx_access_review_items_user ON access_review_items (user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_access_review_items_member ON access_review_items (member_id) WHERE member_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_access_review_items_key ON access_review_items (api_key_id) WHERE api_key_id IS NOT NULL;
COMMENT ON TABLE access_review_items IS 'One row of an access review. Holds no secrets and no key material.';

-- Row policies in shadow mode, like the other tenant tables.
DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['access_reviews', 'access_review_items'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS %I ON %I', t || '_tenant_isolation', t);
        EXECUTE format('CREATE POLICY %I ON %I
            USING ((tenant_id = (NULLIF(current_setting(''app.current_tenant_id'', true), ''''))::uuid)
                OR (current_setting(''app.is_platform_admin'', true) = ''true''))', t || '_tenant_isolation', t);
    END LOOP;
END;
$$;
