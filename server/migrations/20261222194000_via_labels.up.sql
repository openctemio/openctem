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
-- This file adds the table and the functions; the next ones put the column and
-- the triggers on 12 tables, a few at a time, then validate the foreign keys and
-- build the indexes. Live impact of this file: the foreign keys of the new table
-- need a short lock on tenants and users that lets reads through; the limit below
-- keeps a wait for it short. Nothing uses the table yet.
SET LOCAL lock_timeout = '2s';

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

-- The audit entry carries the label in metadata.via_label, before the entry is
-- chained, so the chain covers it. Only this function writes that key: a value the
-- writer gave there, or metadata that is not an object, is a recorded fact and is
-- kept beside it under a free key ending in _given. Refusing instead could lose
-- the whole entry, because many callers only log a failed audit write.
CREATE FUNCTION stamp_audit_via_label() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
DECLARE
    cur   uuid  := NULLIF(current_setting('openctem.via_label', true), '')::uuid;
    meta  jsonb := NEW.metadata;
    aside text  := 'via_label_given';
    label jsonb;
BEGIN
    IF meta IS NULL OR jsonb_typeof(meta) = 'null' THEN
        meta := '{}'::jsonb;
    ELSIF jsonb_typeof(meta) <> 'object' THEN
        meta := jsonb_build_object('metadata_given', meta);
    END IF;
    IF meta ? 'via_label' THEN
        WHILE meta ? aside LOOP
            aside := aside || '_given';
        END LOOP;
        meta := (meta - 'via_label') || jsonb_build_object(aside, meta -> 'via_label');
    END IF;
    IF cur IS NOT NULL THEN
        SELECT jsonb_build_object('id', l.id, 'kind', l.kind, 'name', l.name, 'publisher', l.publisher,
                                  'verified', l.verified, 'suggested', l.suggested, 'person_id', l.person_id)
          INTO STRICT label
          FROM via_labels l
         WHERE l.id = cur;
        meta := meta || jsonb_build_object('via_label', label);
    END IF;
    NEW.metadata := meta;
    RETURN NEW;
END;
$$;
