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
		{"primary first", AssigneeChain{&p, &s, &pg, &sg}, &p, nil, AssigneePrimary},
		{"secondary next", AssigneeChain{nil, &s, &pg, &sg}, &s, nil, AssigneeSecondary},
		{"then the team", AssigneeChain{nil, nil, &pg, &sg}, nil, &pg, AssigneeTeam},
		{"a secondary team", AssigneeChain{nil, nil, nil, &sg}, nil, &sg, AssigneeTeam},
		{"no owner", AssigneeChain{}, nil, nil, AssigneeNone},
	}
	for _, c := range cases {
		u, g, l := c.c.Pick()
		if u != c.user || g != c.group || l != c.level {
			t.Errorf("%s: got %v %v %s", c.name, u, g, l)
		}
	}
}
