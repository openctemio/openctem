package postgres

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// What somebody may change on the list of who can use AI who holds the permission
// for it and is no owner or administrator (docs/specs/ai-rights.md). Read inside the
// transaction that writes, so that a role or level lost meanwhile counts.

// adminRoleIDsSQL is the built-in owner and administrator roles.
//
//nolint:gochecknoglobals // a statement put together once
var adminRoleIDsSQL = `'` + role.OwnerRoleID.String() + `', '` + role.AdminRoleID.String() + `'`

// aiAccessAdminsSQL is the owners and administrators of the tenant $1, by the rule
// of v_user_effective_role: a member who holds one of the two roles by its id.
//
//nolint:gochecknoglobals // a statement put together once
var aiAccessAdminsSQL = `(
	SELECT m.user_id FROM v_user_role_grants g JOIN tenant_members m ON m.tenant_id = g.tenant_id AND m.user_id = g.user_id
	WHERE g.tenant_id = $1 AND g.role_id IN (` + adminRoleIDsSQL + `))`

// aiAccessMayChange refuses (NotAllowedError) the change of these people and
// groups to the level by by.
func aiAccessMayChange(ctx context.Context, q rowQuerier, tenant, by shared.ID, level aiaccess.Level, people, groups []string) error {
	var admin bool
	if err := q.QueryRowContext(ctx, `SELECT $2::uuid IN `+aiAccessAdminsSQL, tenant.String(), by.String()).Scan(&admin); err != nil {
		return fmt.Errorf("read who changes the list: %w", err)
	}
	if admin {
		return nil
	}
	var own aiaccess.Level
	var service bool
	if err := q.QueryRowContext(ctx, aiAccessLevelSQL, tenant.String(), by.String()).Scan(&own, &service); err != nil {
		return fmt.Errorf("read who changes the list: %w", err)
	}
	if service { // never anything of its own
		own = aiaccess.None
	}
	if !own.Covers(level) {
		return &aiaccess.NotAllowedError{TooHigh: true, Own: own, All: len(people) + len(groups)}
	}
	out := &aiaccess.NotAllowedError{Own: own, All: len(people) + len(groups), Reasons: map[aiaccess.Reason]int{}}
	add := func(r aiaccess.Reason, n int) {
		if n > 0 {
			out.Reasons[r] = n
			out.Refused += n
		}
	}
	if len(people) > 0 {
		var self, admins int
		if err := q.QueryRowContext(ctx, `
			SELECT count(*) FILTER (WHERE x = $3), count(*) FILTER (WHERE x <> $3 AND x IN `+aiAccessAdminsSQL+`)
			FROM unnest($2::uuid[]) x`, tenant.String(), pq.Array(people), by.String()).Scan(&self, &admins); err != nil {
			return fmt.Errorf("read who may be changed: %w", err)
		}
		add(aiaccess.Yourself, self)
		add(aiaccess.Administrator, admins)
	}
	if len(groups) > 0 && level != aiaccess.None {
		var directory, mine, admins int
		if err := q.QueryRowContext(ctx, `
			SELECT count(*) FILTER (WHERE directory), count(*) FILTER (WHERE NOT directory AND mine),
			       count(*) FILTER (WHERE NOT directory AND NOT mine AND admins)
			FROM (
				SELECT COALESCE(g.external_source, '') <> '' AS directory,
				       EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = g.id AND gm.user_id = $3
				               AND (gm.expires_at IS NULL OR gm.expires_at > now())) AS mine,
				       EXISTS (SELECT 1 FROM group_members gm WHERE gm.group_id = g.id
				               AND (gm.expires_at IS NULL OR gm.expires_at > now())
				               AND gm.user_id IN `+aiAccessAdminsSQL+`) AS admins
				FROM groups g WHERE g.tenant_id = $1 AND g.id = ANY($2::uuid[])) g`,
			tenant.String(), pq.Array(groups), by.String()).Scan(&directory, &mine, &admins); err != nil {
			return fmt.Errorf("read which groups may be changed: %w", err)
		}
		add(aiaccess.DirectoryGroup, directory)
		add(aiaccess.OwnGroup, mine)
		add(aiaccess.AdministratorGroup, admins)
	}
	if out.Refused > 0 {
		return out
	}
	return nil
}

// MayGiveAI implements group.RoleBindingRepository.
func (r *GroupRoleBindingRepository) MayGiveAI(ctx context.Context, tenantID, groupID, actorID shared.ID, person *shared.ID) error {
	var level aiaccess.Level
	if err := r.db.QueryRowContext(ctx, `
		SELECT COALESCE((SELECT ro.ai_level FROM group_role_bindings b
			JOIN roles ro ON ro.id = b.role_id AND ro.tenant_id = b.tenant_id
			WHERE b.tenant_id = $1 AND b.group_id = $2 AND ro.ai_level IS NOT NULL
			ORDER BY (ro.ai_level = 'work') DESC LIMIT 1), '')`, tenantID.String(), groupID.String()).Scan(&level); err != nil {
		return fmt.Errorf("read how much AI the team gives: %w", err)
	}
	if person != nil {
		return aiAccessMayChange(ctx, r.db, tenantID, actorID, level, []string{person.String()}, nil)
	}
	return aiAccessMayChange(ctx, r.db, tenantID, actorID, level, nil, []string{groupID.String()})
}
