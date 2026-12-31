-- The words of an audit entry that its organization can search: what it reads,
-- without the e-mail address of a platform administrator
-- (docs/specs/organization-log-names-no-administrator.md). The index of the next
-- file holds these words, so that neither the result nor the time of a search
-- says whether a term is in such an address.
--
-- The same rule as audit.AuditLog.ForOrganization; a test compares the two. It
-- uses only the columns of the row and reads no table and no setting.
--
-- Live impact: a new function, no lock on audit_logs.
CREATE FUNCTION audit_log_words(message text, resource_name text, actor_email text, action text, resource_type text, metadata jsonb)
RETURNS tsvector
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE
SET search_path = public, pg_temp
AS $$
DECLARE
    actor     text := COALESCE(actor_email, '');
    shown     text := COALESCE(message, '') || ' ' || COALESCE(resource_name, '');
    address   text := substring(actor FROM '^(?:platform-admin|console|support):(.*)$');
    platform  boolean := address IS NOT NULL OR actor = 'platform-admin';
    names     boolean := metadata ?| ARRAY['platform_admin', 'support_admin'];
    requested boolean := action IN ('sso.change_approved', 'sso.change_rejected');
    person    text := '';
    console   text := '';
    support   text := '';
    proposer  text := '';
    hidden    text;
BEGIN
    -- Earlier versions stored the idle policy with the plain address.
    IF NOT platform AND action = 'tenant.idle_policy_changed' AND actor NOT IN ('', 'control-plane') THEN
        platform := true;
        address := actor;
    END IF;
    IF NOT platform AND NOT COALESCE(names, false) AND NOT requested THEN
        RETURN to_tsvector('english', shown || ' ' || actor);
    END IF;
    IF platform THEN
        actor := 'platform-admin';
    END IF;
    -- An owner chose the person of a support entry, so it shows the name.
    IF resource_type = 'support_grant' THEN
        person := COALESCE(btrim(metadata ->> 'support_admin_name'), '');
        IF strpos(person, '@') > 0 THEN
            person := '';
        END IF;
    END IF;
    -- The addresses of the entry. A query to sort them would make this slow.
    address := lower(btrim(COALESCE(address, '')));
    IF jsonb_typeof(metadata -> 'platform_admin') = 'string' THEN
        console := lower(btrim(metadata ->> 'platform_admin'));
    END IF;
    IF jsonb_typeof(metadata -> 'support_admin') = 'string' THEN
        support := lower(btrim(metadata ->> 'support_admin'));
    END IF;
    IF requested AND jsonb_typeof(metadata -> 'requested_by') = 'string' THEN
        proposer := lower(btrim(metadata ->> 'requested_by'));
    END IF;
    shown := lower(shown);
    LOOP
        -- The longest first: one address can be a part of another.
        hidden := address;
        IF length(console) > length(hidden) THEN hidden := console; END IF;
        IF length(support) > length(hidden) THEN hidden := support; END IF;
        IF length(proposer) > length(hidden) THEN hidden := proposer; END IF;
        EXIT WHEN hidden = '';
        shown := replace(shown, hidden, CASE WHEN person <> '' THEN lower(person) ELSE 'platform administrator' END);
        IF address = hidden THEN address := ''; END IF;
        IF console = hidden THEN console := ''; END IF;
        IF support = hidden THEN support := ''; END IF;
        IF proposer = hidden THEN proposer := ''; END IF;
    END LOOP;
    RETURN to_tsvector('english', shown || ' ' || actor || CASE WHEN platform THEN ' ' || person ELSE '' END);
END;
$$;
COMMENT ON FUNCTION audit_log_words(text, text, text, text, text, jsonb) IS
    'The words an organization can search in an audit entry: what it reads, without the address of a platform administrator. Indexed by idx_audit_logs_words.';
