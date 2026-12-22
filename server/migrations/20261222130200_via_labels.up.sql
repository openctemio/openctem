-- The label on everything an AI agent does (docs/architecture/via-label.md).
--
-- A request made through an agent's connection, by an AI agent or with an API
-- key carries its label to the database as the transaction setting
-- openctem.via_label (postgres.DB). Triggers copy it onto every row the
-- transaction writes to a labelled table, whatever code path, database
-- function or trigger writes the row, and refuse any later change of it. A
-- row without the setting (a person in the console, a scanner, a job) has no
-- label.
--
-- via_labels says who acted, and for whom, under the names of that moment.
--
-- Live impact: one new table; one nullable column on 12 tables (catalog
-- change only, no rewrite, no backfill); triggers whose condition is false for
-- every row written without a label. The foreign keys are added NOT VALID and
-- validated by the next migration; the indexes are built concurrently after it.

CREATE TABLE via_labels (
    id          uuid         NOT NULL DEFAULT uuid_generate_v7(),
    tenant_id   uuid         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind        varchar(16)  NOT NULL,
    person_id   uuid         REFERENCES users(id) ON DELETE SET NULL,
    ref         varchar(2048) NOT NULL,
    name        varchar(200) NOT NULL,
    publisher   varchar(253) NOT NULL DEFAULT '',
    verified    boolean      NOT NULL DEFAULT false,
    suggested   boolean      NOT NULL DEFAULT false,
    fingerprint bytea        NOT NULL,
    created_at  timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_via_labels PRIMARY KEY (id),
    CONSTRAINT uq_via_labels_id_tenant UNIQUE (id, tenant_id),
    CONSTRAINT uq_via_labels_fingerprint UNIQUE (tenant_id, fingerprint),
    CONSTRAINT chk_via_labels_kind CHECK (kind IN ('connected', 'ai_agent', 'api_key')),
    CONSTRAINT chk_via_labels_name CHECK (name <> '')
);
CREATE INDEX idx_via_labels_person ON via_labels (person_id) WHERE person_id IS NOT NULL;
COMMENT ON TABLE via_labels IS
    'Who acted through an AI agent or an API key, for whom, under the names of that moment. Rows never change; a new name makes a new row.';
COMMENT ON COLUMN via_labels.ref IS
    'The application''s client id, the AI agent''s id or the API key''s id. Not a foreign key: the label outlives it.';
COMMENT ON COLUMN via_labels.person_id IS
    'The person the agent acted for. Null once their account is deleted.';

CREATE POLICY via_labels_tenant_isolation ON via_labels
    USING (((tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid)
        OR (current_setting('app.is_platform_admin'::text, true) = 'true'::text)));

-- Only the person may disappear from a label (account deletion).
CREATE FUNCTION refuse_via_label_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.person_id IS NULL
       AND (to_jsonb(NEW) - 'person_id') = (to_jsonb(OLD) - 'person_id') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'an agent label never changes' USING ERRCODE = 'insufficient_privilege';
END;
$$;
CREATE TRIGGER trigger_refuse_via_label_change
    BEFORE UPDATE ON via_labels
    FOR EACH ROW EXECUTE FUNCTION refuse_via_label_change();

-- begin_via_label finds or makes the label and sets it for the rest of the
-- transaction. Called by postgres.DB with values the server took from the
-- credential, never from the request.
CREATE FUNCTION begin_via_label(p_tenant uuid, p_kind text, p_person uuid, p_ref text, p_name text,
                                  p_publisher text, p_verified boolean, p_suggested boolean) RETURNS uuid
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
DECLARE
    fp  bytea := sha256(convert_to(jsonb_build_array(p_kind, p_person, p_ref, p_name, p_publisher,
                                                     p_verified, p_suggested)::text, 'UTF8'));
    lid uuid;
BEGIN
    SELECT id INTO lid FROM via_labels WHERE tenant_id = p_tenant AND fingerprint = fp;
    IF lid IS NULL THEN
        INSERT INTO via_labels (tenant_id, kind, person_id, ref, name, publisher, verified, suggested, fingerprint)
        VALUES (p_tenant, p_kind, p_person, p_ref, p_name, p_publisher, p_verified, p_suggested, fp)
        ON CONFLICT (tenant_id, fingerprint) DO NOTHING;
        SELECT id INTO STRICT lid FROM via_labels WHERE tenant_id = p_tenant AND fingerprint = fp;
    END IF;
    PERFORM set_config('openctem.via_label', lid::text, true);
    RETURN lid;
END;
$$;

-- Copies the transaction's label onto a new row. A label given without the
-- setting is refused: only the setting may name one.
CREATE FUNCTION stamp_via_label() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
DECLARE
    cur uuid := NULLIF(current_setting('openctem.via_label', true), '')::uuid;
BEGIN
    IF cur IS NULL THEN
        RAISE EXCEPTION 'only the platform labels a row' USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.via_id := cur;
    RETURN NEW;
END;
$$;

CREATE FUNCTION refuse_via_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    RAISE EXCEPTION 'the agent label of a row never changes' USING ERRCODE = 'insufficient_privilege';
END;
$$;

DO $do$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['finding_activities', 'finding_comments', 'finding_status_approvals',
        'finding_severity_requests', 'finding_retests', 'remediation_tasks', 'remediation_task_events',
        'scan_runs', 'scan_approval_requests', 'pentest_retests', 'notifications', 'notification_outbox']
    LOOP
        EXECUTE format('ALTER TABLE %I ADD COLUMN via_id uuid', t);
        EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I FOREIGN KEY (via_id, tenant_id)
            REFERENCES via_labels (id, tenant_id) NOT VALID', t, 'fk_' || t || '_via');
        EXECUTE format($q$CREATE TRIGGER zz_stamp_via_label BEFORE INSERT ON %I FOR EACH ROW
            WHEN (NEW.via_id IS NOT NULL OR COALESCE(current_setting('openctem.via_label', true), '') <> '')
            EXECUTE FUNCTION stamp_via_label()$q$, t);
        EXECUTE format('CREATE TRIGGER zz_refuse_via_change BEFORE UPDATE OF via_id ON %I FOR EACH ROW
            WHEN (OLD.via_id IS DISTINCT FROM NEW.via_id) EXECUTE FUNCTION refuse_via_change()', t);
        EXECUTE format('COMMENT ON COLUMN %I.via_id IS %L', t,
            'The label of the AI agent or API key that wrote the row (via_labels); null for a person, a scanner or a job.');
    END LOOP;
END
$do$;

-- The audit entry carries the label inside its metadata, before the entry is
-- chained, so the chain covers it.
CREATE FUNCTION stamp_audit_via_label() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    NEW.metadata := COALESCE(NEW.metadata, '{}'::jsonb) || jsonb_build_object('via', (
        SELECT jsonb_build_object('id', l.id, 'kind', l.kind, 'name', l.name, 'publisher', l.publisher,
                                  'verified', l.verified, 'suggested', l.suggested, 'person_id', l.person_id)
          FROM via_labels l
         WHERE l.id = current_setting('openctem.via_label')::uuid));
    RETURN NEW;
END;
$$;
CREATE TRIGGER zz_stamp_audit_via_label
    BEFORE INSERT ON audit_logs
    FOR EACH ROW
    WHEN (COALESCE(current_setting('openctem.via_label', true), '') <> '')
    EXECUTE FUNCTION stamp_audit_via_label();
