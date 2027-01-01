package accesscontrol

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestAssigneeChainPick(t *testing.T) {
	p, s, pg, sg := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	cases := []struct {
		name  string
		c     AssigneeChain
		user  *shared.ID
		group *shared.ID
		level string
	}{
		{"primary first", AssigneeChain{PrimaryUser: &p, SecondaryUser: &s, PrimaryGroup: &pg, SecondaryGroup: &sg}, &p, nil, AssigneePrimary},
		{"secondary next", AssigneeChain{SecondaryUser: &s, PrimaryGroup: &pg, SecondaryGroup: &sg}, &s, nil, AssigneeSecondary},
		{"then the team", AssigneeChain{PrimaryGroup: &pg, SecondaryGroup: &sg}, nil, &pg, AssigneeTeam},
		{"a secondary team", AssigneeChain{SecondaryGroup: &sg}, nil, &sg, AssigneeTeam},
		{"no owner", AssigneeChain{}, nil, nil, AssigneeNone},
	}
	for _, c := range cases {
		u, g, l := c.c.Pick()
		if u != c.user || g != c.group || l != c.level {
			t.Errorf("%s: got %v %v %s", c.name, u, g, l)
		}
	}
}

func TestAssigneeChainPickedSeveral(t *testing.T) {
	p, s := shared.NewID(), shared.NewID()
	cases := []struct {
		name string
		c    AssigneeChain
		want bool
	}{
		{"several on the chosen level", AssigneeChain{PrimaryUser: &p, Several: SeveralOwners{PrimaryUser: true}}, true},
		{"several only on a level below", AssigneeChain{PrimaryUser: &p, SecondaryUser: &s, Several: SeveralOwners{SecondaryUser: true}}, false},
		{"no owner", AssigneeChain{}, false},
	}
	for _, c := range cases {
		if got := c.c.PickedSeveral(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
