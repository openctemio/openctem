package accesscontrol

import "github.com/openctemio/openctem/server/pkg/domain/shared"

// AssigneeChain is who a finding of an asset goes to when it is assigned to
// the asset's owners: the primary user owner, else the secondary user owner,
// else the owning team (a primary group owner, else a secondary one). Only
// active members and active groups of the tenant take part. An empty chain is
// the "No owner" queue: the finding stays unassigned.
type AssigneeChain struct {
	PrimaryUser    *shared.ID
	SecondaryUser  *shared.ID
	PrimaryGroup   *shared.ID
	SecondaryGroup *shared.ID
}

// Levels of the chain.
const (
	AssigneePrimary   = "primary"
	AssigneeSecondary = "secondary"
	AssigneeTeam      = "team"
	AssigneeNone      = "none"
)

// Pick returns the first link of the chain: a user (userID set) or a team
// (groupID set), and its level. Both nil: no owner.
func (c AssigneeChain) Pick() (userID, groupID *shared.ID, level string) {
	switch {
	case c.PrimaryUser != nil:
		return c.PrimaryUser, nil, AssigneePrimary
	case c.SecondaryUser != nil:
		return c.SecondaryUser, nil, AssigneeSecondary
	case c.PrimaryGroup != nil:
		return nil, c.PrimaryGroup, AssigneeTeam
	case c.SecondaryGroup != nil:
		return nil, c.SecondaryGroup, AssigneeTeam
	default:
		return nil, nil, AssigneeNone
	}
}
