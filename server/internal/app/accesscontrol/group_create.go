package accesscontrol

// A team created with its access and first members (research/825 A1, A7, A9).
// Every rule is checked before the first write, including the recent
// confirmation, and the team, its managed roles and its members are written in
// one transaction: a refused or failed call leaves nothing behind.
//
// The creator is not put into a team that carries access unless they are the
// organization's owner: a member may not change their team's access, and a
// member of a team that holds assets cannot approve their findings. Anyone
// else manages such a team as an administrator. Listing yourself in members
// passes the same check as adding yourself later.

import (
	"context"
	"errors"
	"fmt"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	groupdom "github.com/openctemio/openctem/server/pkg/domain/group"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ErrNewTeamPrivilegedOwnerOnly is ErrPrivilegedTeamOwnerOnly for a team
// being created, where nobody's membership changes.
var ErrNewTeamPrivilegedOwnerOnly = fmt.Errorf("%w (new team)", ErrPrivilegedTeamOwnerOnly)

// MaxNewTeamMembers bounds the members given when a team is created.
const MaxNewTeamMembers = 100

// NewTeamAccess is the access a new team carries (see SetTeamAccessInput).
type NewTeamAccess struct {
	Presets   []string `json:"presets"`
	ScopeMode string   `json:"scope_mode"`
}

// Grants reports whether the access gives the team anything.
func (a *NewTeamAccess) Grants() bool {
	return a != nil && (len(a.Presets) > 0 || a.ScopeMode == TeamScopeAllAssets)
}

// NewTeamMember is a member given when a team is created.
type NewTeamMember struct {
	UserID       string     `json:"user_id" validate:"required,uuid"`
	Role         string     `json:"role" validate:"required,oneof=owner lead member"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	ExpiryReason string     `json:"expiry_reason,omitempty" validate:"max=500"`
}

func (s *GroupService) createGroupWithContents(ctx context.Context, g *groupdom.Group, input CreateGroupInput, creatorUserID shared.ID, actx auditapp.AuditContext) (*groupdom.Group, error) {
	if err := s.requireBindings(); err != nil {
		return nil, err
	}
	actx.TenantID = g.TenantID().String()
	a, err := s.roles.loadGrantActor(ctx, asRoleID(g.TenantID()), actx.ActorID)
	if err != nil {
		return nil, err
	}
	if a.system {
		return nil, fmt.Errorf("%w: a team with access or members is created by a signed-in person", shared.ErrValidation)
	}

	roles, privileged, err := s.newTeamRoles(ctx, g, a, input.Access)
	if err != nil {
		return nil, err
	}
	members, err := s.newTeamMembers(ctx, g, a, roles, input.Members, creatorUserID)
	if err != nil {
		return nil, err
	}

	var by *shared.ID
	if id, err := shared.IDFromString(a.id); err == nil {
		by = &id
	}
	if err := s.bindings.CreateGroupWithContents(ctx, g, members, roles, by); err != nil {
		return nil, fmt.Errorf("failed to create group: %w", err)
	}

	ids := make([]shared.ID, len(members))
	for i, m := range members {
		ids[i] = m.UserID()
		if s.accessControlRepo != nil {
			if err := s.accessControlRepo.RefreshAccessForMemberAdd(ctx, g.ID(), m.UserID()); err != nil {
				s.logger.Error("failed to incrementally refresh access for member add", "error", err)
			}
		}
	}
	if len(roles) > 0 {
		s.invalidateMembers(ctx, g.TenantID(), ids)
	}

	s.logger.Info("group created", "id", g.ID().String(), "name", g.Name())
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionGroupCreated, audit.ResourceTypeGroup, g.ID().String()).
		WithResourceName(g.Name()).
		WithMessage(fmt.Sprintf("Group '%s' created", g.Name())).
		WithMetadata("group_type", input.GroupType))
	if len(roles) > 0 {
		for _, r := range roles {
			s.auditBinding(ctx, actx, g, r, true, len(members))
		}
		s.auditAccessSet(ctx, actx, g, s.teamAccessView(roles), privileged, len(members))
	}
	for _, m := range members {
		s.memberAdded(ctx, g, m, actx)
	}
	return g, nil
}

// newTeamRoles checks the access asked for a new team and builds its managed
// roles, without writing.
func (s *GroupService) newTeamRoles(ctx context.Context, g *groupdom.Group, a grantActor, access *NewTeamAccess) ([]*roledom.Role, bool, error) {
	if access == nil {
		return nil, false, nil
	}
	want, err := wantedPresets(SetTeamAccessInput{Presets: access.Presets, ScopeMode: access.ScopeMode})
	if err != nil {
		return nil, false, err
	}
	if len(want) > groupdom.MaxRoleBindingsPerGroup {
		return nil, false, groupdom.ErrTooManyBindings
	}
	ch, _ := diffAccess(want, nil)
	if len(ch.add) == 0 {
		return nil, false, nil
	}
	if err := ch.requireOffered(); err != nil {
		return nil, false, err
	}
	privileged, err := s.authorizeAccessChange(ctx, g, a, ch)
	if errors.Is(err, ErrPrivilegedTeamOwnerOnly) {
		return nil, false, ErrNewTeamPrivilegedOwnerOnly
	}
	if err != nil {
		return nil, false, err
	}
	createdBy, _ := roledom.ParseID(a.id)
	roles := make([]*roledom.Role, 0, len(ch.add))
	for _, spec := range ch.add {
		r, err := s.roles.newManagedRole(ctx, g, spec, createdBy)
		if err != nil {
			return nil, false, err
		}
		roles = append(roles, r)
	}
	return roles, privileged, nil
}

// newTeamMembers checks each member as AddMember would and adds the creator
// as the team's owner when that is allowed.
func (s *GroupService) newTeamMembers(ctx context.Context, g *groupdom.Group, a grantActor, roles []*roledom.Role, in []NewTeamMember, creator shared.ID) ([]*groupdom.Member, error) {
	if len(in) > MaxNewTeamMembers {
		return nil, fmt.Errorf("%w: at most %d members when a team is created", shared.ErrValidation, MaxNewTeamMembers)
	}
	// AddMember asks for a recent confirmation on the security pool group.
	// Its other once-per-team check, the right to hand out AI, cannot apply:
	// a new team's roles are built from presets, which carry no AI level.
	if len(in) > 0 {
		if err := s.requireSecurityPoolStepUp(ctx, g, a.id); err != nil {
			return nil, err
		}
	}
	members := make([]*groupdom.Member, 0, len(in)+1)
	seen := map[shared.ID]bool{}
	for _, m := range in {
		userID, err := shared.IDFromString(m.UserID)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid user id format", shared.ErrValidation)
		}
		role := groupdom.MemberRole(m.Role)
		if !role.IsValid() {
			return nil, fmt.Errorf("%w: invalid role", shared.ErrValidation)
		}
		if seen[userID] {
			return nil, fmt.Errorf("%w: a member is listed twice", shared.ErrValidation)
		}
		seen[userID] = true
		if s.accessControlRepo != nil {
			inTenant, err := s.accessControlRepo.IsUserInTenant(ctx, g.TenantID(), userID)
			if err != nil {
				return nil, fmt.Errorf("failed to verify user tenant membership: %w", err)
			}
			if !inTenant {
				return nil, fmt.Errorf("%w: user not found", shared.ErrNotFound)
			}
		}
		if err := s.checkMembershipDelegation(ctx, g, userID, a.id); err != nil {
			return nil, err
		}
		if len(roles) > 0 {
			if err := s.checkRoleMembership(ctx, g, roles, userID, a.id, true); err != nil {
				return nil, err
			}
		}
		member, err := groupdom.NewMember(g.ID(), userID, role, nil)
		if err != nil {
			return nil, err
		}
		if err := applyMembershipExpiry(g, member, m.ExpiresAt, m.ExpiryReason, time.Now().UTC()); err != nil {
			return nil, err
		}
		members = append(members, member)
	}
	if seen[creator] || (len(roles) > 0 && !a.owner) {
		return members, nil
	}
	if err := s.checkMembershipDelegation(ctx, g, creator, a.id); err != nil {
		return nil, err
	}
	owner, err := groupdom.NewMember(g.ID(), creator, groupdom.MemberRoleOwner, nil)
	if err != nil {
		return nil, err
	}
	return append([]*groupdom.Member{owner}, members...), nil
}
