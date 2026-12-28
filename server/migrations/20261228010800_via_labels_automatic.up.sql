-- Whether an AI agent did something because a person gave it the work, or ran by
-- itself (docs/specs/via-person-and-names.md).
--
-- Live impact: a column with a constant default changes the catalog only; no row is
-- rewritten. The lock on via_labels is short and the limit keeps a wait for it short.
-- The old function stays for servers that still run while this is applied; a label it
-- makes says "false", as before. Labels of work that ran by itself get another
-- fingerprint; all others keep theirs.
SET LOCAL lock_timeout = '2s';

ALTER TABLE via_labels ADD COLUMN automatic boolean NOT NULL DEFAULT false;
COMMENT ON COLUMN via_labels.automatic IS
    'An AI agent ran by itself (a schedule, an event, a rule); person_id is then who answered for it at the time.';
COMMENT ON COLUMN via_labels.person_id IS
    'The person the agent acted for, or who answered for it when it ran by itself. Null once their account is deleted.';

CREATE FUNCTION begin_via_label(p_tenant uuid, p_kind text, p_person uuid, p_ref text, p_name text,
                                  p_publisher text, p_verified boolean, p_suggested boolean, p_automatic boolean) RETURNS uuid
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
DECLARE
    parts jsonb := jsonb_build_array(p_kind, p_person, p_ref, p_name, p_publisher, p_verified, p_suggested);
    fp    bytea;
    lid   uuid;
BEGIN
    IF p_automatic THEN
        parts := parts || jsonb_build_array('automatic');
    END IF;
    fp := sha256(convert_to(parts::text, 'UTF8'));
    SELECT id INTO lid FROM via_labels WHERE tenant_id = p_tenant AND fingerprint = fp;
    IF lid IS NULL THEN
        INSERT INTO via_labels (tenant_id, kind, person_id, ref, name, publisher, verified, suggested, automatic, fingerprint)
        VALUES (p_tenant, p_kind, p_person, p_ref, p_name, p_publisher, p_verified, p_suggested, p_automatic, fp)
        ON CONFLICT (tenant_id, fingerprint) DO NOTHING;
        SELECT id INTO STRICT lid FROM via_labels WHERE tenant_id = p_tenant AND fingerprint = fp;
    END IF;
    PERFORM set_config('openctem.via_label', lid::text, true);
    RETURN lid;
END;
$$;

-- As before, and an entry of an agent that ran by itself says so: its person answered
-- for the agent and pressed nothing.
CREATE OR REPLACE FUNCTION stamp_audit_via_label() RETURNS trigger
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
               || CASE WHEN l.automatic THEN '{"automatic": true}'::jsonb ELSE '{}'::jsonb END
          INTO STRICT label
          FROM via_labels l
         WHERE l.id = cur;
        meta := meta || jsonb_build_object('via_label', label);
    END IF;
    NEW.metadata := meta;
    RETURN NEW;
END;
$$;
