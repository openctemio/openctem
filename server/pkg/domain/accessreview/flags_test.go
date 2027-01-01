package accessreview

import (
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

func TestFlags(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	recent, old := now.Add(-24*time.Hour), now.Add(-100*24*time.Hour)
	plain := Snapshot{Kind: KindPerson, Role: "member", Roles: []RoleRef{{ID: "m", Name: "Member"}}, LastSeen: &recent, Since: old}

	with := func(f func(*Snapshot)) Snapshot {
		s := plain
		s.Roles = slices.Clone(plain.Roles)
		f(&s)
		return s
	}
	cases := []struct {
		name     string
		cur      Snapshot
		prev     *Snapshot
		reviewed bool
		want     []Flag
	}{
		{"first review has nothing to compare with", plain, nil, false, []Flag{}},
		{"not in the last review", plain, nil, true, []Flag{FlagNew}},
		{"same as last time", plain, &plain, true, []Flag{}},
		{"a new role", with(func(s *Snapshot) { s.Roles = append(s.Roles, RoleRef{ID: "x", Name: "X"}) }), &plain, true, []Flag{FlagMoreAccess}},
		{"a new permission", with(func(s *Snapshot) { s.Permissions = []string{"scans:run"} }), &plain, true, []Flag{FlagMoreAccess}},
		{"less than last time", plain, new(with(func(s *Snapshot) { s.FullData = true })), true, []Flag{}},
		{"admin", with(func(s *Snapshot) { s.Role = "admin" }), nil, false, []Flag{FlagAdministrator}},
		{"privileged custom role", with(func(s *Snapshot) { s.Roles[0] = RoleRef{ID: "c", Custom: true, Privileged: true} }), nil, false, []Flag{FlagPrivilegedRole}},
		{"privileged role through a team", with(func(s *Snapshot) { s.Roles[0] = RoleRef{ID: "c", TeamID: "t", Privileged: true} }), nil, false, []Flag{FlagElevatedTeam}},
		{"direct grant", with(func(s *Snapshot) { s.Grants = 1 }), nil, false, []Flag{FlagDirectGrant}},
		{"not signed in for 100 days", with(func(s *Snapshot) { s.LastSeen = &old }), nil, false, []Flag{FlagNotSeen}},
		{"never signed in, joined long ago", with(func(s *Snapshot) { s.LastSeen = nil }), nil, false, []Flag{FlagNotSeen}},
		{"never signed in, joined this week", with(func(s *Snapshot) { s.LastSeen, s.Since = nil, recent }), nil, false, []Flag{}},
		{"ownerless key that can hand out roles", Snapshot{Kind: KindKey, Permissions: []string{permission.RolesAssign.String()}, LastSeen: &recent, Since: old}, nil, false, []Flag{FlagPrivilegedRole}},
		{"ownerless key that reads", Snapshot{Kind: KindKey, Permissions: []string{permission.AssetsRead.String()}, LastSeen: &recent, Since: old}, nil, false, []Flag{}},
		{"outside person", with(func(s *Snapshot) { s.Outside = true }), nil, false, []Flag{FlagOutside}},
	}
	for _, c := range cases {
		if got := Flags(c.cur, c.prev, c.reviewed, now); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestSnapshotVersion(t *testing.T) {
	a := Snapshot{Kind: KindPerson, Role: "member", Permissions: []string{"b", "a"}}
	b := a
	b.Permissions = []string{"a", "b"}
	seen := time.Now()
	b.LastSeen, b.Apps, b.Keys = &seen, 2, 3
	if a.Version() != b.Version() {
		t.Error("order, last sign-in, apps and keys are not access")
	}
	for name, change := range map[string]func(*Snapshot){
		"role":       func(s *Snapshot) { s.Role = "admin" },
		"status":     func(s *Snapshot) { s.Status = "suspended" },
		"custom":     func(s *Snapshot) { s.Roles = []RoleRef{{ID: "r"}} },
		"team":       func(s *Snapshot) { s.Teams = []TeamRef{{ID: "t"}} },
		"permission": func(s *Snapshot) { s.Permissions = []string{"a"} },
		"full data":  func(s *Snapshot) { s.FullData = true },
		"AI":         func(s *Snapshot) { s.AI = AIUse },
		"grant":      func(s *Snapshot) { s.Grants = 1 },
	} {
		c := a
		change(&c)
		if c.Version() == a.Version() {
			t.Errorf("%s does not change the version", name)
		}
	}
}
