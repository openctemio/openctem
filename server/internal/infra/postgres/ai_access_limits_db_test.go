package postgres

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (f *aiAccessFixture) makeAdmin(id shared.ID) {
	f.t.Helper()
	f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, id.String(), f.tenant.String(), role.AdminRoleID.String())
}

func aiPeople(ids ...shared.ID) []aiaccess.Subject {
	out := make([]aiaccess.Subject, 0, len(ids))
	for _, id := range ids {
		out = append(out, aiaccess.Person(id))
	}
	return out
}

// What somebody who is no owner or administrator may change on the list, one rule
// at a time, and that a refused change writes nothing.
func TestAIAccess_ManagerLimits_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	manager, an, binh, boss := f.person(f.tenant, "Manager"), f.person(f.tenant, "An"), f.person(f.tenant, "Binh"), f.person(f.tenant, "Boss")
	stranger := f.person(f.other, "Stranger")
	f.makeAdmin(boss)
	mine, bosses, plain := f.group(f.tenant, "Mine", manager, an), f.group(f.tenant, "Bosses", boss, an), f.group(f.tenant, "Plain", an, binh)
	directory, over := f.group(f.tenant, "Directory", an), f.group(f.tenant, "Over", an, manager, boss)
	f.exec(`UPDATE groups SET external_source = 'scim' WHERE id = $1`, directory.String())
	f.exec(`UPDATE group_members SET expires_at = now() - interval '1 minute' WHERE group_id = $1 AND user_id <> $2`, over.String(), an.String())

	set := func(level aiaccess.Level, who ...aiaccess.Subject) (int, error) {
		got, err := f.repo.Set(ctx, f.tenant, &manager, level, who)
		return len(got), err
	}
	entries := func() int {
		return len(f.ids(`SELECT user_id FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.tenant_id = $1 AND r.ai_level IS NOT NULL
			UNION ALL SELECT group_id FROM group_role_bindings b JOIN roles r ON r.id = b.role_id WHERE b.tenant_id = $1 AND r.ai_level IS NOT NULL`))
	}
	// refused: without reasons the level is too high.
	refused := func(why string, level aiaccess.Level, reasons map[aiaccess.Reason]int, who ...aiaccess.Subject) {
		t.Helper()
		before := entries()
		_, err := set(level, who...)
		var no *aiaccess.NotAllowedError
		require.ErrorAs(t, err, &no, why)
		require.ErrorIs(t, err, shared.ErrForbidden, why)
		require.Equal(t, reasons == nil, no.TooHigh, why)
		require.Equal(t, len(who), no.All, why)
		n := 0
		for r, c := range reasons {
			n += c
			require.Equal(t, c, no.Reasons[r], "%s: %s", why, r)
		}
		require.Equal(t, n, no.Refused, why)
		require.Equal(t, before, entries(), why+": something was written")
	}

	refused("not on the list gives nobody", aiaccess.Use, nil, aiPeople(an)...)
	f.set(aiaccess.Use, aiPeople(manager, boss)...)
	refused("more than their own", aiaccess.Work, nil, aiPeople(an)...)
	refused("themselves off", aiaccess.None, map[aiaccess.Reason]int{aiaccess.Yourself: 1}, aiPeople(manager)...)
	refused("an administrator off", aiaccess.None, map[aiaccess.Reason]int{aiaccess.Administrator: 1}, aiPeople(boss)...)
	refused("two of three", aiaccess.Use, map[aiaccess.Reason]int{aiaccess.Yourself: 1, aiaccess.Administrator: 1}, aiPeople(an, manager, boss)...)
	refused("groups", aiaccess.Use, map[aiaccess.Reason]int{aiaccess.OwnGroup: 1, aiaccess.AdministratorGroup: 1, aiaccess.DirectoryGroup: 1},
		aiaccess.Group(mine), aiaccess.Group(bosses), aiaccess.Group(directory), aiaccess.Group(plain), aiaccess.Person(binh))

	n, err := set(aiaccess.Use, aiaccess.Person(an), aiaccess.Group(plain), aiaccess.Group(over))
	require.NoError(t, err, "a membership that is over does not count")
	require.Equal(t, 3, n)
	_, err = set(aiaccess.Use, aiPeople(binh, stranger)...)
	require.ErrorIs(t, err, shared.ErrNotFound, "another organization")

	// Taking away stays possible: what is above their own level, and any group.
	f.set(aiaccess.Work, aiaccess.Person(an), aiaccess.Group(directory), aiaccess.Group(bosses))
	n, err = set(aiaccess.Use, aiPeople(an)...)
	require.NoError(t, err, "lowering")
	require.Equal(t, 1, n)
	n, err = set(aiaccess.None, aiaccess.Person(an), aiaccess.Group(directory), aiaccess.Group(bosses))
	require.NoError(t, err)
	require.Equal(t, 3, n)

	// The level counts by any way, and as it is when it is written.
	f.set(aiaccess.Work, aiaccess.Group(mine))
	_, err = set(aiaccess.Work, aiPeople(binh)...)
	require.NoError(t, err, "work through a group")
	f.set(aiaccess.None, aiaccess.Group(mine), aiaccess.Person(manager))
	refused("the level was taken away", aiaccess.Use, nil, aiPeople(an)...)
	n, err = set(aiaccess.None, aiPeople(binh)...)
	require.NoError(t, err, "without a level they still take away")
	require.Equal(t, 1, n)

	// An administrator of another organization is none here.
	f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, stranger.String(), f.other.String(), role.AdminRoleID.String())
	_, err = f.repo.Set(ctx, f.tenant, &stranger, aiaccess.Use, aiPeople(binh))
	require.ErrorIs(t, err, shared.ErrForbidden)

	// An administrator is not limited.
	for _, level := range []aiaccess.Level{aiaccess.Work, aiaccess.None} {
		_, err = f.repo.Set(ctx, f.tenant, &boss, level, append(aiPeople(boss, an), aiaccess.Group(directory), aiaccess.Group(bosses)))
		require.NoError(t, err)
	}
}

// The list says whose role lets them give findings to AI, and how many could and
// are not on it.
func TestAIAccess_WhoGivesFindings_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	an, viewer, boss := f.person(f.tenant, "An"), f.person(f.tenant, "Viewer"), f.person(f.tenant, "Boss")
	f.person(f.other, "Stranger")
	f.exec(`UPDATE user_roles SET role_id = $2 WHERE user_id = $1`, viewer.String(), role.ViewerRoleID.String())
	f.makeAdmin(boss)
	page, err := f.repo.List(ctx, f.tenant, aiaccess.Filter{Limit: 10})
	require.NoError(t, err)
	require.Equal(t, 2, page.Missing, "the member and the administrator")

	f.set(aiaccess.Use, aiaccess.Person(an), aiaccess.Person(viewer), aiaccess.Group(f.group(f.tenant, "Bosses", boss)))
	page, err = f.repo.List(ctx, f.tenant, aiaccess.Filter{Limit: 10})
	require.NoError(t, err)
	require.Zero(t, page.Missing)
	got := map[string]bool{}
	for _, e := range page.Entries {
		got[e.Name] = e.GivesFindings
	}
	require.Equal(t, map[string]bool{"An": true, "Viewer": false, "Bosses": false}, got)
}

// Who is missing on the list, in all and of one role, and the roles of who is on
// it. Nobody who may not act now, no service account, nobody of another
// organization.
func TestAIAccess_NotListed_DB(t *testing.T) {
	f := newAIAccessFixture(t)
	ctx := context.Background()
	an, binh, viewer, boss, off := f.person(f.tenant, "An"), f.person(f.tenant, "binh"), f.person(f.tenant, "Viewer"), f.person(f.tenant, "Boss"), f.person(f.tenant, "Off")
	stranger := f.person(f.other, "Stranger")
	f.exec(`UPDATE user_roles SET role_id = $2 WHERE user_id = $1`, viewer.String(), role.ViewerRoleID.String())
	f.exec(`UPDATE tenant_members SET status = 'suspended' WHERE user_id = $1 AND tenant_id = $2`, off.String(), f.tenant.String())
	f.makeAdmin(boss)
	names := func(tenant shared.ID, of *shared.ID) (out []string, n aiaccess.NotListed) {
		t.Helper()
		n, err := f.repo.NotListed(ctx, tenant, of)
		require.NoError(t, err)
		for _, e := range n.People {
			out = append(out, e.Name)
			require.NotEmpty(t, e.Email)
		}
		require.Equal(t, len(out), n.Total)
		return out, n
	}
	member, view := role.MemberRoleID, role.ViewerRoleID
	got, _ := names(f.tenant, nil)
	require.Equal(t, []string{"An", "binh", "Boss"}, got, "by name; the viewer's role gives no findings")
	got, n := names(f.tenant, &member)
	require.Equal(t, []string{"An", "binh", "Boss"}, got)
	require.Equal(t, 3, n.Holders)

	f.set(aiaccess.Use, aiaccess.Person(an), aiaccess.Group(f.group(f.tenant, "Night", binh)))
	got, _ = names(f.tenant, nil)
	require.Equal(t, []string{"Boss"}, got, "through a group counts as listed")
	got, n = names(f.tenant, &member)
	require.Equal(t, []string{"Boss"}, got)
	require.Equal(t, 3, n.Holders)
	got, n = names(f.tenant, &view)
	require.Equal(t, []string{"Viewer"}, got, "a role asked for counts everybody who holds it")
	require.Equal(t, 1, n.Holders)

	// Another organization sees its own people only, also for a role of this one.
	got, _ = names(f.other, nil)
	require.Equal(t, []string{"Stranger"}, got)
	custom := shared.NewID()
	f.exec(`INSERT INTO roles (id, tenant_id, slug, name) VALUES ($1::uuid, $2, $1::text, 'SOC analyst')`, custom.String(), f.tenant.String())
	f.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, an.String(), f.tenant.String(), custom.String())
	got, n = names(f.other, &custom)
	require.Empty(t, got)
	require.Zero(t, n.Holders)
	_ = stranger

	page, err := f.repo.List(ctx, f.tenant, aiaccess.Filter{Limit: 10, Kind: aiaccess.KindPerson})
	require.NoError(t, err)
	require.Len(t, page.Entries, 1)
	require.Equal(t, []aiaccess.Role{{ID: role.MemberRoleID, Name: "Member", Slug: "member", System: true},
		{ID: custom, Name: "SOC analyst", Slug: custom.String()}}, page.Entries[0].Roles, "not the entry on the list itself")
}
