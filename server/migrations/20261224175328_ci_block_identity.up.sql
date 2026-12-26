-- A blocked project or group of an all-projects CI trust configuration is
-- matched by the ids its host gives it as well as by its path.
-- project_id (a project row): the project the block is for.
-- known_project_ids, known_namespace_ids (a group row): the projects and
-- namespaces seen in the group. seen_as: the path a blocked project, or the
-- top-level name a blocked group, last asked under when it is not its own.
ALTER TABLE ci_trust_new_repositories
    ADD COLUMN IF NOT EXISTS known_project_ids   TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS known_namespace_ids TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS seen_as             TEXT   NOT NULL DEFAULT '' CHECK (char_length(seen_as) <= 500);

-- Blocked projects without an id take it from the configuration's runs and
-- pipelines, or from the repository asset, only when all of them name one
-- and the same project; else the next refused run gives it.
-- lock-ok(dml): only the rows a person blocked, a few in a small table
WITH blocked AS (
    SELECT n.tenant_id, n.config_id, n.name, c.provider, c.issuer
    FROM ci_trust_new_repositories n
    JOIN ci_trust_configs c ON c.id = n.config_id AND c.tenant_id = n.tenant_id
    WHERE n.kind = 'project' AND n.state = 'blocked' AND n.project_id = ''
), seen AS (
    SELECT b.config_id, b.name, p.external_repo_id AS id
    FROM blocked b
    JOIN ci_pipelines p ON p.tenant_id = b.tenant_id AND p.trust_config_id = b.config_id
        AND p.provider = b.provider AND p.issuer = b.issuer AND lower(p.repository_name) = b.name
    UNION
    SELECT b.config_id, b.name, p.external_repo_id
    FROM blocked b
    JOIN ci_runs r ON r.tenant_id = b.tenant_id AND r.trust_config_id = b.config_id AND lower(r.repository) = b.name
    JOIN ci_pipelines p ON p.id = r.pipeline_id AND p.tenant_id = r.tenant_id
        AND p.provider = b.provider AND p.issuer = b.issuer
    UNION
    SELECT b.config_id, b.name, ar.repo_id
    FROM blocked b
    JOIN assets a ON a.tenant_id = b.tenant_id AND a.asset_type = 'repository'
        AND a.name = regexp_replace(rtrim(b.issuer, '/'), '^https?://', '') || '/' || b.name
    JOIN asset_repositories ar ON ar.asset_id = a.id
    WHERE COALESCE(ar.repo_id, '') <> '' AND char_length(ar.repo_id) <= 64
), one AS (
    SELECT config_id, name, min(id) AS id FROM seen WHERE id <> '' GROUP BY config_id, name HAVING count(DISTINCT id) = 1
)
UPDATE ci_trust_new_repositories n SET project_id = one.id
FROM one
WHERE n.config_id = one.config_id AND n.kind = 'project' AND n.name = one.name AND n.state = 'blocked' AND n.project_id = '';

-- Blocked groups: an id belongs to the group it was last seen in when the
-- group was blocked. An id seen elsewhere only since then stays the group's.
-- lock-ok(dml): only the rows a person blocked, a few in a small table
WITH seen AS (
    SELECT b.config_id, b.name AS blocked, p.group_name, p.project_id, p.namespace_id, p.last_seen
    FROM ci_trust_new_repositories b
    JOIN ci_trust_new_repositories p ON p.config_id = b.config_id AND p.tenant_id = b.tenant_id AND p.kind = 'project'
        AND (b.decided_at IS NULL OR p.first_seen <= b.decided_at)
    WHERE b.kind = 'group' AND b.state = 'blocked'
), projects AS (
    SELECT DISTINCT ON (config_id, blocked, project_id) config_id, blocked, project_id AS id, group_name
    FROM seen WHERE project_id <> '' ORDER BY config_id, blocked, project_id, last_seen DESC, group_name
), namespaces AS (
    SELECT DISTINCT ON (config_id, blocked, namespace_id) config_id, blocked, namespace_id AS id, group_name
    FROM seen WHERE namespace_id <> '' ORDER BY config_id, blocked, namespace_id, last_seen DESC, group_name
), ids AS (
    SELECT b.config_id, b.name,
        ARRAY(SELECT id FROM projects p WHERE p.config_id = b.config_id AND p.blocked = b.name AND p.group_name = b.name ORDER BY id LIMIT 1000) AS projects,
        ARRAY(SELECT id FROM namespaces s WHERE s.config_id = b.config_id AND s.blocked = b.name AND s.group_name = b.name ORDER BY id LIMIT 1000) AS namespaces
    FROM ci_trust_new_repositories b WHERE b.kind = 'group' AND b.state = 'blocked'
)
UPDATE ci_trust_new_repositories n SET known_project_ids = ids.projects, known_namespace_ids = ids.namespaces
FROM ids
WHERE n.config_id = ids.config_id AND n.kind = 'group' AND n.name = ids.name AND n.state = 'blocked';

DO $$
DECLARE
    p_all bigint; p_left bigint; g_all bigint; g_left bigint;
BEGIN
    SELECT count(*) FILTER (WHERE kind = 'project'), count(*) FILTER (WHERE kind = 'project' AND project_id = ''),
           count(*) FILTER (WHERE kind = 'group'), count(*) FILTER (WHERE kind = 'group' AND known_namespace_ids = '{}')
    INTO p_all, p_left, g_all, g_left
    FROM ci_trust_new_repositories WHERE state = 'blocked';
    RAISE NOTICE 'ci blocks: % projects (% take their id from the next refused run), % groups (% likewise)', p_all, p_left, g_all, g_left;
END $$;
