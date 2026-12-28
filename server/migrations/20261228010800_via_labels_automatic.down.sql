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
          INTO STRICT label
          FROM via_labels l
         WHERE l.id = cur;
        meta := meta || jsonb_build_object('via_label', label);
    END IF;
    NEW.metadata := meta;
    RETURN NEW;
END;
$$;
DROP FUNCTION IF EXISTS begin_via_label(uuid, text, uuid, text, text, text, boolean, boolean, boolean);
COMMENT ON COLUMN via_labels.person_id IS
    'The person the agent acted for. Null once their account is deleted.';
ALTER TABLE via_labels DROP COLUMN IF EXISTS automatic;
