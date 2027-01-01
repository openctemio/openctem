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
	// Several says which of them is only the earliest named of more than one.
	Several SeveralOwners
}

// SeveralOwners marks the links of a chain that more than one owner shares.
type SeveralOwners struct {
	PrimaryUser, SecondaryUser, PrimaryGroup, SecondaryGroup bool
}

// PickedSeveral reports whether the link Pick returns is one of several of
// its kind, so that taking the first is a choice nobody made.
func (c AssigneeChain) PickedSeveral() bool {
	switch {
	case c.PrimaryUser != nil:
		return c.Several.PrimaryUser
	case c.SecondaryUser != nil:
		return c.Several.SecondaryUser
	case c.PrimaryGroup != nil:
		return c.Several.PrimaryGroup
	default:
		return c.Several.SecondaryGroup
	}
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
