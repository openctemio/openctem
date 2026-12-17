-- ci_connections_upgrade (up)
--
-- CI connections: blocking rules are off by default (owner decision
-- 2026-12-17, docs/architecture/ci-runner-identity.md, "Every project on
-- this GitLab"). A connection that accepts every project of its GitLab
-- (rules.all_repositories) was saved with two values nobody chose:
--   * require_protected_ref = true, forced by the server on creation and when
--     an edit switched the connection to every project;
--   * admit_new_repositories = false, the folded-away default of the form, so
--     a project seen for the first time waited for approval.
-- Such a connection gets the new defaults: every branch accepted, and new
-- projects accepted automatically (rules.new_repositories = 'accept'). A value
-- someone chose is kept:
--   * require_protected_ref stays when an audited edit of the connection
--     changed it (other than the value the server forced when an edit
--     switched it to every project), or when the connection had it on before
--     an edit switched it to every project (chosen on the named connection);
--   * new projects stay held (rules.new_repositories = 'hold') when an
--     audited edit changed admit_new_repositories while the connection
--     accepted every project and it is off now; on now means accept.
-- A connection already saved with new_repositories keeps it. A GitLab
-- connection that names its groups or projects keeps its lists (typed by a
-- person) and gets every branch where protected-only was never changed by an
-- audited edit (the wizard's preselected default).
--
-- The choices are read from the connection's own audit rows
-- (ci_trust_config.updated, the before and after configuration in
-- changes), once, through idx_audit_logs_action_logged_at (action first).
-- Data change, no schema change. Idempotent: a changed row carries
-- new_repositories and no forced require_protected_ref. Writes no audit row
-- (the audit log is a hash chain). Batches of 500 connections, each row
-- locked only for its batch; updated_at moves so a form opened before the
-- upgrade is refused on save rather than writing the old values back.
DO $$
DECLARE
    n integer;
BEGIN
    CREATE TEMP TABLE ci_upgrade_choices ON COMMIT DROP AS
        SELECT a.tenant_id,
               a.resource_id AS config_id,
               bool_or(
                   (
                       -- any edit that changed it, except the one the server
                       -- forced when an edit switched to every project
                       COALESCE((a.changes->'before'->'config'->'rules'->>'require_protected_ref')::boolean, false)
                           <> COALESCE((a.changes->'after'->'config'->'rules'->>'require_protected_ref')::boolean, false)
                       AND NOT (
                           NOT COALESCE((a.changes->'before'->'config'->'rules'->>'all_repositories')::boolean, false)
                           AND COALESCE((a.changes->'after'->'config'->'rules'->>'all_repositories')::boolean, false)
                       )
                   )
                   OR (
                       NOT COALESCE((a.changes->'before'->'config'->'rules'->>'all_repositories')::boolean, false)
                       AND COALESCE((a.changes->'after'->'config'->'rules'->>'all_repositories')::boolean, false)
                       AND COALESCE((a.changes->'before'->'config'->'rules'->>'require_protected_ref')::boolean, false)
                   )
               ) AS protected_chosen,
               bool_or(
                   COALESCE((a.changes->'before'->'config'->'rules'->>'all_repositories')::boolean, false)
                   AND COALESCE((a.changes->'after'->'config'->'rules'->>'all_repositories')::boolean, false)
                   AND COALESCE((a.changes->'before'->'config'->'rules'->>'admit_new_repositories')::boolean, false)
                       <> COALESCE((a.changes->'after'->'config'->'rules'->>'admit_new_repositories')::boolean, false)
               ) AS admit_chosen
          FROM audit_logs a
         WHERE a.action = 'ci_trust_config.updated'
           AND a.resource_type = 'ci_trust_config'
           AND a.tenant_id IS NOT NULL
           AND jsonb_typeof(a.changes->'before'->'config'->'rules') = 'object'
           AND jsonb_typeof(a.changes->'after'->'config'->'rules') = 'object'
         GROUP BY a.tenant_id, a.resource_id;

    LOOP
        UPDATE ci_trust_configs t
           SET rules = jsonb_set(
                   CASE
                       WHEN COALESCE((t.rules->>'require_protected_ref')::boolean, false)
                            AND NOT b.protected_chosen
                       THEN jsonb_set(t.rules, '{require_protected_ref}', 'false'::jsonb)
                       ELSE t.rules
                   END,
                   '{new_repositories}',
                   CASE
                       WHEN b.admit_chosen
                            AND NOT COALESCE((t.rules->>'admit_new_repositories')::boolean, false)
                       THEN '"hold"'::jsonb
                       ELSE '"accept"'::jsonb
                   END),
               updated_at = now()
          FROM (
                SELECT c.id,
                       COALESCE(ch.protected_chosen, false) AS protected_chosen,
                       COALESCE(ch.admit_chosen, false) AS admit_chosen
                  FROM ci_trust_configs c
                  LEFT JOIN ci_upgrade_choices ch
                    ON ch.tenant_id = c.tenant_id AND ch.config_id = c.id::text
                 WHERE COALESCE((c.rules->>'all_repositories')::boolean, false)
                   AND NOT (c.rules ? 'new_repositories')
                 ORDER BY c.id
                 LIMIT 500
                   FOR UPDATE OF c
               ) b
         WHERE t.id = b.id;
        GET DIAGNOSTICS n = ROW_COUNT;
        EXIT WHEN n = 0;
    END LOOP;

    -- GitLab connections that name their groups or projects: the setup
    -- wizard preselected "Only protected branches and tags". Where no
    -- audited edit ever changed it, it was the default, not a choice: every
    -- branch is accepted, like a new connection. GitHub connections are not
    -- touched (there the switch only works with deployment environments an
    -- administrator listed on purpose).
    LOOP
        UPDATE ci_trust_configs t
           SET rules = jsonb_set(t.rules, '{require_protected_ref}', 'false'::jsonb),
               updated_at = now()
          FROM (
                SELECT c.id
                  FROM ci_trust_configs c
                  LEFT JOIN ci_upgrade_choices ch
                    ON ch.tenant_id = c.tenant_id AND ch.config_id = c.id::text
                 WHERE c.provider = 'gitlab'
                   AND NOT COALESCE((c.rules->>'all_repositories')::boolean, false)
                   AND COALESCE((c.rules->>'require_protected_ref')::boolean, false)
                   AND NOT COALESCE(ch.protected_chosen, false)
                 ORDER BY c.id
                 LIMIT 500
                   FOR UPDATE OF c
               ) b
         WHERE t.id = b.id;
        GET DIAGNOSTICS n = ROW_COUNT;
        EXIT WHEN n = 0;
    END LOOP;
END
$$;
