package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AIAccessRepository keeps the list of who can use AI
// (docs/specs/ai-access-list.md). An entry is a role of the organization marked
// with roles.ai_level, held by a person (user_roles) or by a group
// (group_role_bindings); v_user_role_grants resolves both.
type AIAccessRepository struct {
	db *DB
}

// NewAIAccessRepository creates the repository.
func NewAIAccessRepository(db *DB) *AIAccessRepository { return &AIAccessRepository{db: db} }

var _ aiaccess.Repository = (*AIAccessRepository)(nil)

// aiAccessLevelSQL is the level of $2 in the tenant $1, and whether $2 is a
// service account. SECURITY: such an account counts by its owner, who must be a
// person who may act in this tenant now: leaving it does not clear
// service_owner_id.
//
//nolint:gochecknoglobals // a statement put together once
var aiAccessLevelSQL = `
	SELECT COALESCE((
		SELECT ro.ai_level
		FROM v_user_role_grants v
		JOIN roles ro ON ro.id = v.role_id AND ro.tenant_id = v.tenant_id
		WHERE v.tenant_id = $1 AND v.user_id = who.id AND ro.ai_level IS NOT NULL
		  AND EXISTS (SELECT 1 FROM users p WHERE p.id = who.id AND p.kind <> 'service')
		  AND ` + strings.ReplaceAll(personMayActSQL, "$2", "who.id") + `
		ORDER BY (ro.ai_level = 'work') DESC
		LIMIT 1), ''), who.service
	FROM (
		SELECT a.kind = 'service' AS service,
		       CASE WHEN a.kind <> 'service' THEN a.id
		            WHEN a.service_tenant_id = $1 AND principal_is_active($1, a.id)
		                 AND NOT EXISTS (SELECT 1 FROM ai_agents g WHERE g.user_id = a.id) THEN a.service_owner_id
		       END AS id
		FROM users a WHERE a.id = $2
	) who`

// LevelOf implements aiaccess.Repository.
func (r *AIAccessRepository) LevelOf(ctx context.Context, tenant, person shared.ID) (aiaccess.Held, error) {
	var h aiaccess.Held
	err := r.db.QueryRowContext(ctx, aiAccessLevelSQL, tenant.String(), person.String()).Scan(&h.Level, &h.ByOwner)
	if errors.Is(err, sql.ErrNoRows) {
		return aiaccess.Held{}, nil
	}
	if err != nil {
		return aiaccess.Held{}, fmt.Errorf("read who can use AI: %w", err)
	}
	return h, nil
}

// Givers implements aiaccess.Repository.
func (r *AIAccessRepository) Givers(ctx context.Context, tenant shared.ID) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT u.name FROM tenant_members m
		JOIN users u ON u.id = m.user_id AND u.status = 'active' AND u.kind <> 'service'
		JOIN v_user_effective_role ver ON ver.tenant_id = m.tenant_id AND ver.user_id = m.user_id
		WHERE m.tenant_id = $1 AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now())
		  AND ver.role IN ('owner', 'admin') AND u.name <> ''
		ORDER BY (ver.role = 'admin') DESC, u.last_login_at DESC NULLS LAST, u.id LIMIT 3`, tenant.String())
	if err != nil {
		return nil, fmt.Errorf("read who can give AI: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("read who can give AI: %w", err)
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// aiAccessLinesSQL is every line of the list of the tenant $1 that the filter
// ($2 words as a pattern, $3 kind, $4 level) finds.
const aiAccessLinesSQL = `
	WITH ai AS (SELECT id, ai_level FROM roles WHERE tenant_id = $1 AND ai_level IS NOT NULL),
	lines AS (
		SELECT 'group' AS kind, g.id, g.name, '' AS email, '' AS avatar, g.is_active AS active, ai.ai_level AS level,
		       false AS external, COALESCE(g.external_source, '') <> '' AS directory, b.created_by AS added_by, b.created_at AS added_at
		FROM group_role_bindings b
		JOIN ai ON ai.id = b.role_id
		JOIN groups g ON g.id = b.group_id AND g.tenant_id = b.tenant_id
		WHERE b.tenant_id = $1 AND $3 IN ('', 'group') AND ($2 = '' OR g.name ILIKE $2)
		UNION ALL
		SELECT 'person', u.id, u.name, u.email, COALESCE(u.avatar_url, ''),
		       m.status = 'active' AND u.status = 'active' AND u.kind <> 'service' AND (m.expires_at IS NULL OR m.expires_at > now()),
		       ai.ai_level, m.kind = 'external', false, ur.assigned_by, ur.assigned_at
		FROM user_roles ur
		JOIN ai ON ai.id = ur.role_id
		JOIN users u ON u.id = ur.user_id
		JOIN tenant_members m ON m.tenant_id = ur.tenant_id AND m.user_id = ur.user_id
		WHERE ur.tenant_id = $1 AND $3 IN ('', 'person') AND ($2 = '' OR u.name ILIKE $2 OR u.email ILIKE $2)
	), found AS (SELECT * FROM lines WHERE $4 = '' OR level = $4)`

// The sets of people of the tenant $1 the counts below put together. Each is read
// once and they meet as sets, so that a count takes time by the number of people
// whatever the statistics of the tables say. Asked person by person, a planner
// without fresh statistics reads every group membership again for each of them.

// aiAccessActingSQL is everybody who may act now. The account is read by its id
// alone: joined, its status could be the way in, once more for every member.
const aiAccessActingSQL = `(
	SELECT m.user_id FROM tenant_members m
	WHERE m.tenant_id = $1 AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now())
	  AND (SELECT u.status = 'active' AND u.kind <> 'service' FROM users u WHERE u.id = m.user_id))`

// aiGiversSQL is everybody whose role in the tenant $1 lets them give findings to
// AI, on the list or not: owners, administrators and who holds the permission.
//
//nolint:gochecknoglobals // a statement put together once
var aiGiversSQL = `(
	SELECT a.user_id FROM ` + aiAccessAdminsSQL + ` a
	UNION
	SELECT v.user_id FROM v_user_role_grants v JOIN role_permissions rp ON rp.role_id = v.role_id
	WHERE v.tenant_id = $1 AND rp.permission_id IN ('` +
	strings.Join(aiperm.Spellings(permission.AITriageTrigger.String()), "','") + `'))`

// aiListedSQL is everybody of the tenant $1 who is on the list, by any way.
const aiListedSQL = `(
	SELECT l.user_id FROM v_user_role_grants l JOIN roles ro ON ro.id = l.role_id AND ro.ai_level IS NOT NULL
	WHERE l.tenant_id = $1)`

// aiAccessPeopleSQL counts who can use AI now, each person once, by the rule of
// LevelOf.
const aiAccessPeopleSQL = `
	SELECT count(*) FROM (` + aiListedSQL + ` INTERSECT ` + aiAccessActingSQL + ` INTERSECT (
		SELECT o.user_id FROM v_user_role_grants o JOIN roles oro ON oro.id = o.role_id AND oro.ai_level IS NULL
		WHERE o.tenant_id = $1)) x`

// aiAccessMissingSQL is the people whose role lets them give findings to AI and who
// are not on the list; aiAccessHoldersSQL is who holds the role $2 and may act now.
//
//nolint:gochecknoglobals // statements put together once
var (
	aiAccessMissingSQL = aiGiversSQL + ` INTERSECT ` + aiAccessActingSQL + ` EXCEPT ` + aiListedSQL
	aiAccessHoldersSQL = `(
	SELECT h.user_id FROM v_user_role_grants h WHERE h.tenant_id = $1 AND h.role_id = $2) INTERSECT ` + aiAccessActingSQL
)

func aiAccessArgs(tenant shared.ID, f aiaccess.Filter) []any {
	words := ""
	if f.Search != "" {
		words = wrapLikePattern(f.Search)
	}
	return []any{tenant.String(), words, string(f.Kind), string(f.Level)}
}

// List implements aiaccess.Repository.
func (r *AIAccessRepository) List(ctx context.Context, tenant shared.ID, f aiaccess.Filter) (aiaccess.Page, error) {
	var page aiaccess.Page
	args := aiAccessArgs(tenant, f)
	if err := r.db.QueryRowContext(ctx, aiAccessLinesSQL+` SELECT count(*) FROM found`, args...).Scan(&page.Total); err != nil {
		return aiaccess.Page{}, fmt.Errorf("count who can use AI: %w", err)
	}
	if err := r.db.QueryRowContext(ctx, aiAccessPeopleSQL, tenant.String()).Scan(&page.People); err != nil {
		return aiaccess.Page{}, fmt.Errorf("count the people who can use AI: %w", err)
	}
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM (`+aiAccessMissingSQL+`) x`, tenant.String()).Scan(&page.Missing); err != nil {
		return aiaccess.Page{}, fmt.Errorf("count who is missing on the list: %w", err)
	}
	if page.Total == 0 {
		return page, nil
	}
	rows, err := r.db.QueryContext(ctx, aiAccessLinesSQL+`
		SELECT p.kind, p.id, p.name, p.email, p.avatar, p.active, p.level, p.external, p.directory, p.added_at,
		       COALESCE((SELECT a.name FROM users a WHERE a.id = p.added_by), ''),
		       CASE WHEN p.kind = 'group' THEN (
		            SELECT count(*) FROM group_members gm
		            JOIN tenant_members m ON m.user_id = gm.user_id AND m.tenant_id = $1 AND m.status = 'active'
		            WHERE gm.group_id = p.id AND (gm.expires_at IS NULL OR gm.expires_at > now())) ELSE 0 END,
		       p.kind = 'person' AND p.id IN (SELECT user_id FROM `+aiGiversSQL+` g)
		FROM (SELECT * FROM found ORDER BY kind, lower(name), id LIMIT $5 OFFSET $6) p
		ORDER BY p.kind, lower(p.name), p.id`, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return aiaccess.Page{}, fmt.Errorf("list who can use AI: %w", err)
	}
	defer rows.Close()
	at := map[shared.ID]int{} // the people of the page
	for rows.Next() {
		var e aiaccess.Entry
		var kind, id, level string
		if err := rows.Scan(&kind, &id, &e.Name, &e.Email, &e.Avatar, &e.Active, &level, &e.External, &e.Directory, &e.AddedAt, &e.AddedBy, &e.Members, &e.GivesFindings); err != nil {
			return aiaccess.Page{}, fmt.Errorf("read who can use AI: %w", err)
		}
		sid, err := shared.IDFromString(id)
		if err != nil {
			return aiaccess.Page{}, fmt.Errorf("read who can use AI: %w", err)
		}
		e.Subject, e.Level = aiaccess.Subject{Kind: aiaccess.Kind(kind), ID: sid}, aiaccess.Level(level)
		if e.Subject.Kind == aiaccess.KindPerson {
			at[sid] = len(page.Entries)
		}
		page.Entries = append(page.Entries, e)
	}
	if err := rows.Err(); err != nil {
		return aiaccess.Page{}, fmt.Errorf("read who can use AI: %w", err)
	}
	if err := r.addRoles(ctx, tenant, page.Entries, at); err != nil {
		return aiaccess.Page{}, err
	}
	return page, r.addWays(ctx, tenant, page.Entries, at)
}

// Candidates implements aiaccess.Repository.
func (r *AIAccessRepository) Candidates(ctx context.Context, tenant shared.ID, search string, limit int) ([]aiaccess.Entry, int, error) {
	args := aiAccessArgs(tenant, aiaccess.Filter{Search: search})[:2]
	rows, err := r.db.QueryContext(ctx, `
		WITH ai AS (SELECT id, ai_level FROM roles WHERE tenant_id = $1 AND ai_level IS NOT NULL),
		found AS (
			SELECT 'group' AS kind, g.id, g.name, '' AS email, '' AS avatar, false AS external, COALESCE(g.external_source, '') <> '' AS directory
			FROM groups g WHERE g.tenant_id = $1 AND g.is_active AND ($2 = '' OR g.name ILIKE $2)
			UNION ALL
			SELECT 'person', u.id, u.name, u.email, COALESCE(u.avatar_url, ''), m.kind = 'external', false
			FROM tenant_members m JOIN users u ON u.id = m.user_id AND u.status = 'active' AND u.kind <> 'service'
			WHERE m.tenant_id = $1 AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now())
			  AND ($2 = '' OR u.name ILIKE $2 OR u.email ILIKE $2)
		)
		SELECT p.kind, p.id, p.name, p.email, p.avatar, p.external, p.directory, p.total,
		       COALESCE(CASE WHEN p.kind = 'group'
		            THEN (SELECT ai.ai_level FROM group_role_bindings b JOIN ai ON ai.id = b.role_id WHERE b.tenant_id = $1 AND b.group_id = p.id LIMIT 1)
		            ELSE (SELECT ai.ai_level FROM user_roles ur JOIN ai ON ai.id = ur.role_id WHERE ur.tenant_id = $1 AND ur.user_id = p.id LIMIT 1) END, ''),
		       CASE WHEN p.kind = 'group' THEN (
		            SELECT count(*) FROM group_members gm
		            JOIN tenant_members m ON m.user_id = gm.user_id AND m.tenant_id = $1 AND m.status = 'active'
		            WHERE gm.group_id = p.id AND (gm.expires_at IS NULL OR gm.expires_at > now())) ELSE 0 END
		FROM (SELECT f.*, count(*) OVER () AS total FROM found f ORDER BY f.kind, lower(f.name), f.id LIMIT $3) p
		ORDER BY p.kind, lower(p.name), p.id`, append(args, limit)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list who can be given AI: %w", err)
	}
	defer rows.Close()
	var out []aiaccess.Entry
	total := 0
	for rows.Next() {
		e := aiaccess.Entry{Active: true}
		var kind, id, level string
		if err := rows.Scan(&kind, &id, &e.Name, &e.Email, &e.Avatar, &e.External, &e.Directory, &total, &level, &e.Members); err != nil {
			return nil, 0, fmt.Errorf("read who can be given AI: %w", err)
		}
		sid, err := shared.IDFromString(id)
		if err != nil {
			return nil, 0, fmt.Errorf("read who can be given AI: %w", err)
		}
		e.Subject, e.Level = aiaccess.Subject{Kind: aiaccess.Kind(kind), ID: sid}, aiaccess.Level(level)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// Lately implements aiaccess.Repository. An outside AI application counts by the
// last use of its connection, or the day it was made when never used; a key only
// by its audited calls over MCP, as its own last use says nothing of the API used.
func (r *AIAccessRepository) Lately(ctx context.Context, tenant shared.ID) ([]aiaccess.Entry, error) {
	rows, err := r.db.QueryContext(ctx, `
		WITH used AS (
			SELECT requested_by AS user_id, max(requested_at) AS at FROM ai_triage_results
			WHERE tenant_id = $1 AND requested_by IS NOT NULL AND requested_at > now() - interval '30 days' GROUP BY 1
			UNION ALL
			SELECT triggered_by, max(created_at) FROM ai_runs
			WHERE tenant_id = $1 AND triggered_by IS NOT NULL AND created_at > now() - interval '30 days' GROUP BY 1
			UNION ALL
			SELECT user_id, max(updated_at) FROM ai_assistant_conversations
			WHERE tenant_id = $1 AND updated_at > now() - interval '30 days' GROUP BY 1
			UNION ALL
			SELECT user_id, max(COALESCE(last_used_at, created_at)) FROM mcp_oauth_grants
			WHERE tenant_id = $1 AND COALESCE(last_used_at, created_at) > now() - interval '30 days' GROUP BY 1
			UNION ALL
			SELECT k.user_id, max(c.logged_at) FROM api_keys k
			CROSS JOIN LATERAL (
				SELECT a.logged_at FROM audit_logs a
				WHERE a.actor_id = k.user_id AND a.tenant_id = $1 AND a.logged_at > now() - interval '30 days'
				  AND a.action IN ('mcp.tool_called', 'mcp.prompt_gotten') AND a.metadata ->> 'api_key_id' = k.id::text
				ORDER BY a.logged_at DESC LIMIT 1) c
			WHERE k.tenant_id = $1 AND k.user_id IS NOT NULL AND k.last_used_at > now() - interval '30 days' GROUP BY 1
		), once AS (SELECT user_id, max(at) AS at FROM used GROUP BY user_id)
		SELECT u.id, u.name, u.email, COALESCE(u.avatar_url, '')
		FROM once o
		JOIN tenant_members m ON m.tenant_id = $1 AND m.user_id = o.user_id AND m.status = 'active' AND (m.expires_at IS NULL OR m.expires_at > now())
		JOIN users u ON u.id = o.user_id AND u.status = 'active' AND u.kind <> 'service'
		WHERE NOT EXISTS (SELECT 1 FROM v_user_role_grants v
		                  JOIN roles ro ON ro.id = v.role_id AND ro.tenant_id = v.tenant_id AND ro.ai_level IS NOT NULL
		                  WHERE v.tenant_id = $1 AND v.user_id = o.user_id)
		ORDER BY o.at DESC, u.id LIMIT $2`, tenant.String(), aiaccess.MaxAtOnce)
	if err != nil {
		return nil, fmt.Errorf("list who used AI lately: %w", err)
	}
	defer rows.Close()
	var out []aiaccess.Entry
	for rows.Next() {
		e := aiaccess.Entry{Active: true}
		var id string
		if err := rows.Scan(&id, &e.Name, &e.Email, &e.Avatar); err != nil {
			return nil, fmt.Errorf("read who used AI lately: %w", err)
		}
		uid, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("read who used AI lately: %w", err)
		}
		e.Subject = aiaccess.Person(uid)
		out = append(out, e)
	}
	return out, rows.Err()
}

// addWays adds the groups through which the people of a page also have AI.
func (r *AIAccessRepository) addWays(ctx context.Context, tenant shared.ID, entries []aiaccess.Entry, at map[shared.ID]int) error {
	if len(at) == 0 {
		return nil
	}
	ids := make([]string, 0, len(at))
	for id := range at {
		ids = append(ids, id.String())
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT v.user_id, g.id, g.name, COALESCE(ro.ai_level, '')
		FROM v_user_role_grants v
		JOIN roles ro ON ro.id = v.role_id AND ro.tenant_id = v.tenant_id AND ro.ai_level IS NOT NULL
		JOIN groups g ON g.id = v.group_id AND g.tenant_id = v.tenant_id
		WHERE v.tenant_id = $1 AND v.source = 'group' AND v.user_id = ANY($2::uuid[])
		ORDER BY lower(g.name), g.id`, tenant.String(), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("list the groups that give AI: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var user, group, level string
		var w aiaccess.Way
		if err := rows.Scan(&user, &group, &w.Name, &level); err != nil {
			return fmt.Errorf("read the groups that give AI: %w", err)
		}
		uid, err := shared.IDFromString(user)
		if err != nil {
			return fmt.Errorf("read the groups that give AI: %w", err)
		}
		if w.Group, err = shared.IDFromString(group); err != nil {
			return fmt.Errorf("read the groups that give AI: %w", err)
		}
		w.Level = aiaccess.Level(level)
		entries[at[uid]].Through = append(entries[at[uid]].Through, w)
	}
	return rows.Err()
}

// addRoles adds the roles of the people of a page.
func (r *AIAccessRepository) addRoles(ctx context.Context, tenant shared.ID, entries []aiaccess.Entry, at map[shared.ID]int) error {
	if len(at) == 0 {
		return nil
	}
	ids := make([]string, 0, len(at))
	for id := range at {
		ids = append(ids, id.String())
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT v.user_id, ro.id, ro.name, ro.slug, ro.is_system
		FROM v_user_role_grants v
		JOIN roles ro ON ro.id = v.role_id AND ro.ai_level IS NULL
		WHERE v.tenant_id = $1 AND v.user_id = ANY($2::uuid[])
		ORDER BY ro.name, ro.id`, tenant.String(), pq.Array(ids))
	if err != nil {
		return fmt.Errorf("list the roles of who can use AI: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var user, id string
		var held aiaccess.Role
		if err := rows.Scan(&user, &id, &held.Name, &held.Slug, &held.System); err != nil {
			return fmt.Errorf("read the roles of who can use AI: %w", err)
		}
		uid, err := shared.IDFromString(user)
		if err != nil {
			return fmt.Errorf("read the roles of who can use AI: %w", err)
		}
		if held.ID, err = shared.IDFromString(id); err != nil {
			return fmt.Errorf("read the roles of who can use AI: %w", err)
		}
		entries[at[uid]].Roles = append(entries[at[uid]].Roles, held)
	}
	return rows.Err()
}

// NotListed implements aiaccess.Repository.
func (r *AIAccessRepository) NotListed(ctx context.Context, tenant shared.ID, role *shared.ID) (aiaccess.NotListed, error) {
	var out aiaccess.NotListed
	set, args := aiAccessMissingSQL, []any{tenant.String()}
	if role != nil {
		args = append(args, role.String())
		set = aiAccessHoldersSQL + ` EXCEPT ` + aiListedSQL
		if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM (`+aiAccessHoldersSQL+`) x`, args...).Scan(&out.Holders); err != nil {
			return aiaccess.NotListed{}, fmt.Errorf("count who holds a role: %w", err)
		}
	}
	rows, err := r.db.QueryContext(ctx, `SELECT u.id, u.name, u.email, COALESCE(u.avatar_url, ''), m.kind = 'external', count(*) OVER ()
		FROM (`+set+`) x JOIN users u ON u.id = x.user_id JOIN tenant_members m ON m.tenant_id = $1 AND m.user_id = x.user_id`+
		fmt.Sprintf(` ORDER BY lower(u.name), u.id LIMIT %d`, aiaccess.MaxAtOnce), args...)
	if err != nil {
		return aiaccess.NotListed{}, fmt.Errorf("list who is missing on the list: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		e := aiaccess.Entry{Active: true}
		var id string
		if err := rows.Scan(&id, &e.Name, &e.Email, &e.Avatar, &e.External, &out.Total); err != nil {
			return aiaccess.NotListed{}, fmt.Errorf("read who is missing on the list: %w", err)
		}
		uid, err := shared.IDFromString(id)
		if err != nil {
			return aiaccess.NotListed{}, fmt.Errorf("read who is missing on the list: %w", err)
		}
		e.Subject = aiaccess.Person(uid)
		out.People = append(out.People, e)
	}
	return out, rows.Err()
}

// Matching implements aiaccess.Repository.
func (r *AIAccessRepository) Matching(ctx context.Context, tenant shared.ID, f aiaccess.Filter) ([]aiaccess.Subject, error) {
	rows, err := r.db.QueryContext(ctx, aiAccessLinesSQL+` SELECT kind, id FROM found ORDER BY kind, id LIMIT $5`,
		append(aiAccessArgs(tenant, f), aiaccess.MaxAtOnce+1)...)
	if err != nil {
		return nil, fmt.Errorf("find who can use AI: %w", err)
	}
	defer rows.Close()
	var out []aiaccess.Subject
	for rows.Next() {
		var kind, id string
		if err := rows.Scan(&kind, &id); err != nil {
			return nil, fmt.Errorf("find who can use AI: %w", err)
		}
		sid, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("find who can use AI: %w", err)
		}
		out = append(out, aiaccess.Subject{Kind: aiaccess.Kind(kind), ID: sid})
	}
	return out, rows.Err()
}

// WithoutAI implements aiaccess.Repository.
func (r *AIAccessRepository) WithoutAI(ctx context.Context, tenant shared.ID, of []aiaccess.Subject) ([]shared.ID, error) {
	var people, groups []string
	for _, s := range of {
		if s.Kind == aiaccess.KindGroup {
			groups = append(groups, s.ID.String())
		} else {
			people = append(people, s.ID.String())
		}
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT DISTINCT w.user_id FROM ai_triage_waiters w
		JOIN ai_triage_results t ON t.id = w.run_id AND t.tenant_id = w.tenant_id AND t.status = 'pending'
		WHERE w.tenant_id = $1
		  AND (w.user_id = ANY($2::uuid[]) OR w.user_id IN (
		       SELECT gm.user_id FROM group_members gm JOIN groups g ON g.id = gm.group_id
		       WHERE g.tenant_id = $1 AND g.id = ANY($3::uuid[])))
		  AND NOT EXISTS (SELECT 1 FROM v_user_role_grants v
		                  JOIN roles ro ON ro.id = v.role_id AND ro.tenant_id = v.tenant_id AND ro.ai_level IS NOT NULL
		                  WHERE v.tenant_id = $1 AND v.user_id = w.user_id)`,
		tenant.String(), pq.Array(people), pq.Array(groups))
	if err != nil {
		return nil, fmt.Errorf("find who waits without AI: %w", err)
	}
	defer rows.Close()
	var out []shared.ID
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("find who waits without AI: %w", err)
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, fmt.Errorf("find who waits without AI: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// The subjects of a change with their present level. A person given a level must
// be somebody who may hold one; anybody with a membership can be taken off.
const (
	aiAccessPeopleNowSQL = `
		SELECT u.id, u.name, COALESCE((
		       SELECT ro.ai_level FROM user_roles ur JOIN roles ro ON ro.id = ur.role_id AND ro.tenant_id = ur.tenant_id
		       WHERE ur.tenant_id = $1 AND ur.user_id = u.id AND ro.ai_level IS NOT NULL LIMIT 1), '')
		FROM tenant_members m JOIN users u ON u.id = m.user_id
		WHERE m.tenant_id = $1 AND m.user_id = ANY($2::uuid[])
		  AND ($3 = '' OR (u.kind <> 'service' AND u.status = 'active' AND m.status = 'active'
		                   AND (m.expires_at IS NULL OR m.expires_at > now())))`
	aiAccessGroupsNowSQL = `
		SELECT g.id, g.name, COALESCE((
		       SELECT ro.ai_level FROM group_role_bindings b JOIN roles ro ON ro.id = b.role_id AND ro.tenant_id = b.tenant_id
		       WHERE b.tenant_id = $1 AND b.group_id = g.id AND ro.ai_level IS NOT NULL LIMIT 1), '')
		FROM groups g
		WHERE g.tenant_id = $1 AND g.id = ANY($2::uuid[]) AND $3::text IS NOT NULL`
)

// aiRoleNames name the two roles where a role is shown by itself (the audit log,
// what somebody's access consists of).
var aiRoleNames = map[aiaccess.Level]string{aiaccess.Use: "Use AI", aiaccess.Work: "Take work by itself (AI)"}

// Set implements aiaccess.Repository.
func (r *AIAccessRepository) Set(ctx context.Context, tenant shared.ID, by *shared.ID, level aiaccess.Level, who []aiaccess.Subject) (_ []aiaccess.Change, err error) {
	ids := map[aiaccess.Kind][]string{}
	seen := map[aiaccess.Subject]bool{}
	for _, s := range who {
		if !seen[s] {
			seen[s] = true
			ids[s.Kind] = append(ids[s.Kind], s.ID.String())
		}
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("change who can use AI: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	role, err := aiRole(ctx, tx, tenant, level)
	if err != nil {
		return nil, err
	}
	if by != nil {
		if err := aiAccessMayChange(ctx, tx, tenant, *by, level, ids[aiaccess.KindPerson], ids[aiaccess.KindGroup]); err != nil {
			return nil, err
		}
	}
	var actor sql.NullString
	if by != nil {
		actor = sql.NullString{String: by.String(), Valid: true}
	}
	var out []aiaccess.Change
	for _, k := range []struct{ kind, now, take, give string }{
		{
			string(aiaccess.KindPerson), aiAccessPeopleNowSQL,
			`DELETE FROM user_roles WHERE tenant_id = $1 AND user_id = ANY($2::uuid[])
				AND role_id IN (SELECT id FROM roles WHERE tenant_id = $1 AND ai_level IS NOT NULL)`,
			`INSERT INTO user_roles (tenant_id, user_id, role_id, assigned_by, assigned_at)
				SELECT $1::uuid, id, $3::uuid, $4::uuid, now() FROM unnest($2::uuid[]) id`,
		},
		{
			string(aiaccess.KindGroup), aiAccessGroupsNowSQL,
			`DELETE FROM group_role_bindings WHERE tenant_id = $1 AND group_id = ANY($2::uuid[])
				AND role_id IN (SELECT id FROM roles WHERE tenant_id = $1 AND ai_level IS NOT NULL)`,
			`INSERT INTO group_role_bindings (tenant_id, group_id, role_id, created_by)
				SELECT $1::uuid, id, $3::uuid, $4::uuid FROM unnest($2::uuid[]) id`,
		},
	} {
		wanted := ids[aiaccess.Kind(k.kind)]
		if len(wanted) == 0 {
			continue
		}
		changed, err := aiAccessChanges(ctx, tx, aiaccess.Kind(k.kind), k.now, tenant, level, wanted)
		if err != nil {
			return nil, err
		}
		if len(changed) == 0 {
			continue
		}
		which := make([]string, len(changed))
		for i, c := range changed {
			which[i] = c.Subject.ID.String()
		}
		if _, err := tx.ExecContext(ctx, k.take, tenant.String(), pq.Array(which)); err != nil {
			return nil, fmt.Errorf("take AI away: %w", err)
		}
		if level != aiaccess.None {
			if _, err := tx.ExecContext(ctx, k.give, tenant.String(), pq.Array(which), role, actor); err != nil {
				return nil, fmt.Errorf("give AI: %w", err)
			}
		}
		out = append(out, changed...)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("change who can use AI: %w", err)
	}
	return out, nil
}

// aiRole returns the role of the level, making both on first use, and holds both
// so that one change of the list waits for the other.
func aiRole(ctx context.Context, tx *sql.Tx, tenant shared.ID, level aiaccess.Level) (string, error) {
	if level != aiaccess.None {
		for _, l := range []aiaccess.Level{aiaccess.Use, aiaccess.Work} {
			id := shared.NewID().String()
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO roles (id, tenant_id, slug, name, is_system, ai_level)
				VALUES ($1::uuid, $2, 'ai:' || $1::text, $3, false, $4) ON CONFLICT (tenant_id, ai_level) WHERE ai_level IS NOT NULL DO NOTHING`,
				id, tenant.String(), aiRoleNames[l], string(l)); err != nil {
				return "", fmt.Errorf("make the AI roles: %w", err)
			}
		}
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT id, ai_level FROM roles WHERE tenant_id = $1 AND ai_level IS NOT NULL ORDER BY ai_level FOR NO KEY UPDATE`, tenant.String())
	if err != nil {
		return "", fmt.Errorf("read the AI roles: %w", err)
	}
	defer rows.Close()
	var out string
	for rows.Next() {
		var id, l string
		if err := rows.Scan(&id, &l); err != nil {
			return "", fmt.Errorf("read the AI roles: %w", err)
		}
		if aiaccess.Level(l) == level {
			out = id
		}
	}
	return out, rows.Err()
}

// aiAccessChanges returns the wanted subjects whose level is another one now.
func aiAccessChanges(ctx context.Context, tx *sql.Tx, kind aiaccess.Kind, query string, tenant shared.ID, level aiaccess.Level, wanted []string) ([]aiaccess.Change, error) {
	rows, err := tx.QueryContext(ctx, query, tenant.String(), pq.Array(wanted), string(level))
	if err != nil {
		return nil, fmt.Errorf("read who is changed: %w", err)
	}
	defer rows.Close()
	found := 0
	var out []aiaccess.Change
	for rows.Next() {
		found++
		var id, before string
		c := aiaccess.Change{Subject: aiaccess.Subject{Kind: kind}}
		if err := rows.Scan(&id, &c.Name, &before); err != nil {
			return nil, fmt.Errorf("read who is changed: %w", err)
		}
		if c.Before = aiaccess.Level(before); c.Before == level {
			continue
		}
		if c.Subject.ID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("read who is changed: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read who is changed: %w", err)
	}
	if found != len(wanted) {
		return nil, fmt.Errorf("%w: person or group not found", shared.ErrNotFound)
	}
	return out, nil
}
