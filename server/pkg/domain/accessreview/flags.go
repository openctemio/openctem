package accessreview

import (
	"slices"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Flag is a reason to look at a row.
type Flag string

const (
	FlagNew            Flag = "new"
	FlagMoreAccess     Flag = "more_access"
	FlagAdministrator  Flag = "administrator"
	FlagPrivilegedRole Flag = "privileged_role"
	FlagElevatedTeam   Flag = "elevated_team"
	FlagDirectGrant    Flag = "direct_grant"
	FlagNotSeen        Flag = "not_seen"
	FlagOutside        Flag = "outside"
)

var roleRank = map[string]int{"viewer": 1, "member": 2, "admin": 3, "owner": 4}

var aiRank = map[string]int{AIUse: 1, AIWork: 2}

// Flags are the reasons to look at a row. prev is its access at the last
// finished review (nil when it was not in it); reviewed says whether there
// was one: the first review has nothing to compare with.
func Flags(cur Snapshot, prev *Snapshot, reviewed bool, now time.Time) []Flag {
	out := []Flag{}
	switch {
	case reviewed && prev == nil:
		out = append(out, FlagNew)
	case reviewed && moreThan(cur, *prev):
		out = append(out, FlagMoreAccess)
	}
	if cur.Role == "owner" || cur.Role == "admin" ||
		slices.ContainsFunc(cur.Roles, func(r RoleRef) bool { return r.Administrator }) {
		out = append(out, FlagAdministrator)
	}
	// A key without an owner has no role: its scopes are what it can do.
	if slices.ContainsFunc(cur.Roles, func(r RoleRef) bool {
		return r.TeamID == "" && r.Custom && r.Privileged && !r.Administrator
	}) || (cur.Kind == KindKey && permission.IsPrivilegedRole(cur.Permissions, cur.FullData)) {
		out = append(out, FlagPrivilegedRole)
	}
	if slices.ContainsFunc(cur.Roles, func(r RoleRef) bool { return r.TeamID != "" && r.Privileged }) {
		out = append(out, FlagElevatedTeam)
	}
	if cur.Grants > 0 {
		out = append(out, FlagDirectGrant)
	}
	last := cur.Since
	if cur.LastSeen != nil {
		last = *cur.LastSeen
	}
	if now.Sub(last) > NotSeenAfter {
		out = append(out, FlagNotSeen)
	}
	if cur.Outside {
		out = append(out, FlagOutside)
	}
	return out
}

// moreThan reports whether cur reaches anything prev did not.
func moreThan(cur, prev Snapshot) bool {
	added := func(now, before []string) bool {
		return slices.ContainsFunc(now, func(v string) bool { return !slices.Contains(before, v) })
	}
	newerGrant := cur.LastGrant != nil && (prev.LastGrant == nil || cur.LastGrant.After(*prev.LastGrant))
	return added(cur.roleKeys(), prev.roleKeys()) ||
		added(cur.teamIDs(), prev.teamIDs()) ||
		added(cur.Permissions, prev.Permissions) ||
		(cur.FullData && !prev.FullData) ||
		roleRank[cur.Role] > roleRank[prev.Role] ||
		aiRank[cur.AI] > aiRank[prev.AI] ||
		cur.Grants > prev.Grants || newerGrant
}
