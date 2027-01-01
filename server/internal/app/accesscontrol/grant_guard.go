package accesscontrol

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/aiperm"
	groupdom "github.com/openctemio/openctem/server/pkg/domain/group"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	roledom "github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Role-grant ceiling.
//
// Every path that changes a user's role set (AssignRole, SetUserRoles and
// therefore GrantExactRoles, BulkAssignRoleToUsers, RemoveRole) and every path
// that changes what a custom role carries (CreateRole, UpdateRole) is checked
// against the acting user's own grants, read from the database:
//
//   - only an owner may grant the owner role;
//   - anyone else may grant only roles whose permissions they hold themselves
//     (and full data access only if they have it), so an administrator can
//     neither grant a role above their own nor raise their own privileges;
//   - removing a role (RemoveRole, or a role that SetUserRoles drops) needs the
//     same: nobody may take away a role they could not have given;
//   - only an owner may change the role set of a user who holds the owner
//     role, and the tenant's owner (membership role 'owner') always keeps it;
//   - only an owner may change the role set of another administrator (a user
//     holding the system admin role): administrators manage members and
//     viewers, not their peers. Changing one's own role set is not a peer
//     change and stays subject to the rules above;
//   - only an owner may make someone an administrator (settings decision B2):
//     granting the system admin role to a user who does not hold it yet needs
//     an owner, on every path (AssignRole, SetUserRoles, BulkAssign, and so
//     user creation and invitations);
//   - no custom role may carry an admin-only permission (settings decision
//     B1, permission.AdminOnlyPermissions), whoever builds it.
//
// The handler-level check (assertCanGrantPermissions) lets administrators
// through, so this is where the rule is enforced. An empty actor is a system
// path (invitation acceptance without an inviter, SCIM, SSO); it may not grant
// the owner role and is otherwise not limited.

// ErrGrantForbidden is returned when the actor may not make a role change.
var ErrGrantForbidden = fmt.Errorf("%w: role change not allowed", shared.ErrForbidden)

type grantActor struct {
	id       string // the acting user; empty for a system path
	system   bool
	owner    bool
	admin    bool
	fullData bool
	perms    map[string]bool
}

func (s *RoleService) loadGrantActor(ctx context.Context, tid roledom.ID, actorID string) (grantActor, error) {
	if actorID == "" {
		return grantActor{system: true}, nil
	}
	uid, err := roledom.ParseID(actorID)
	if err != nil {
		return grantActor{}, fmt.Errorf("%w: invalid actor id format", shared.ErrValidation)
	}
	roles, err := s.roleRepo.GetUserRoles(ctx, tid, uid)
	if err != nil {
		return grantActor{}, fmt.Errorf("load actor roles: %w", err)
	}
	a := grantActor{id: uid.String(), perms: map[string]bool{}}
	for _, r := range roles {
		if r.ID() == roledom.OwnerRoleID {
			a.owner = true
		}
		a.admin = a.admin || r.ID() == roledom.AdminRoleID
	}
	// Full data access may also come through a team's role binding.
	if a.fullData, err = s.roleRepo.HasFullDataAccess(ctx, tid, uid); err != nil {
		return grantActor{}, fmt.Errorf("load actor full data access: %w", err)
	}
	perms, err := s.roleRepo.GetUserPermissions(ctx, tid, uid)
	if err != nil {
		return grantActor{}, fmt.Errorf("load actor permissions: %w", err)
	}
	for _, p := range perms {
		a.perms[aiperm.Canonical(p)] = true
	}
	return a, nil
}

// mayGrant reports whether the actor may give someone role r.
func (a grantActor) mayGrant(r *roledom.Role) error {
	if r.ID() == roledom.OwnerRoleID && !a.owner {
		return fmt.Errorf("%w: only an owner can grant the owner role", ErrGrantForbidden)
	}
	if err := a.mayCarry(r.Permissions(), r.HasFullDataAccess()); err != nil {
		return fmt.Errorf("%w (role %q)", err, r.Name())
	}
	return nil
}

// mayRevoke reports whether the actor may take role r away from someone. The
// ceiling is the same as for granting: a delegated role manager cannot strip a
// role (system admin, member, or a custom role) whose permissions they do not
// hold, and only an owner can remove the owner role.
func (a grantActor) mayRevoke(r *roledom.Role) error {
	if err := a.mayGrant(r); err != nil {
		return fmt.Errorf("cannot remove it: %w", err)
	}
	return nil
}

// mayEdit reports whether the actor may turn role r into (newPerms, newFull).
// The ceiling covers both sides: the actor must be able to hand out the new
// set, and must also hold everything the role carries today, because an
// editor who cannot grant a permission may not strip it either (DeleteRole
// and mayRevoke apply the same rule).
func (a grantActor) mayEdit(r *roledom.Role, newPerms []string, newFull bool) error {
	if err := a.mayCarry(newPerms, newFull); err != nil {
		return err
	}
	if err := a.mayCarry(r.Permissions(), r.HasFullDataAccess()); err != nil {
		return fmt.Errorf("cannot change it: %w (role %q)", err, r.Name())
	}
	return nil
}

// mayCarry reports whether the actor may hand out this permission set.
func (a grantActor) mayCarry(perms []string, fullData bool) error {
	if a.system || a.owner {
		return nil
	}
	for _, p := range perms {
		if !permission.Covers(func(q string) bool { return a.perms[q] }, p) {
			return fmt.Errorf("%w: it carries %s, which you do not hold", ErrGrantForbidden, p)
		}
	}
	if fullData && !a.fullData {
		return fmt.Errorf("%w: it carries full data access, which you do not have", ErrGrantForbidden)
	}
	return nil
}

// ErrExternalRoleCeiling refuses a role above the ceiling of the trust with
// an outside member's home organization (viewer or member), or the owner
// role for an outside member.
var ErrExternalRoleCeiling = fmt.Errorf("%w: the trust with this member's organization allows at most the member role; administrator, full data access and other privileged roles are not part of it", ErrGrantForbidden)

// ErrExternalTeamFullData refuses full data access for an outside member
// through a team: an outside person gets it only by a direct, per-person
// grant (with the inviter's or assigner's step-up), never as a side effect
// of joining a team.
var ErrExternalTeamFullData = fmt.Errorf("%w: someone outside your organization gets full data access only through a role given to them directly, never through a team", ErrGrantForbidden)

// OutsideMembersError is ErrExternalTeamFullData naming the members who stand
// in the way, so the client can say who they are instead of only refusing.
// errors.Is(err, ErrExternalTeamFullData) holds for it.
type OutsideMembersError struct {
	Members []groupdom.OutsideMember
}

func (e *OutsideMembersError) Error() string { return ErrExternalTeamFullData.Error() }

func (e *OutsideMembersError) Unwrap() error { return ErrExternalTeamFullData }

// capExternalTarget enforces the outside-member rules (RFC-058 as amended by
// RFC-095 §4.2) when actorID gives user uid role r:
//
//   - the owner role never (also refused by a database trigger);
//   - a privileged role (admin, full data access, or a privileged
//     permission) needs the actor's recent re-authentication, and is refused
//     when an active trust with the member's home organization caps them
//     (the trust's max_role is viewer or member);
//   - a trust capping them at viewer refuses anything but viewer.
//
// A service account cannot hold a privileged role at all. It applies to
// every actor; the step-up gate itself skips system paths and grants carried
// out for someone else (an invitation being accepted). No-op when no
// membership reader is wired.
func (s *RoleService) capExternalTarget(ctx context.Context, actorID string, tid, uid roledom.ID, r *roledom.Role) error {
	if r == nil {
		return nil
	}
	privileged := r.ID() == roledom.OwnerRoleID || r.ID() == roledom.AdminRoleID ||
		permission.IsAboveMember(r.Permissions(), r.HasFullDataAccess())
	if err := s.capServiceAccount(ctx, uid, r); err != nil {
		return err
	}
	if s.membershipReader == nil {
		return nil
	}
	if !privileged && (s.externalCeiling == nil || r.ID() == roledom.ViewerRoleID) {
		return nil
	}
	t, err := shared.IDFromString(tid.String())
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	u, err := shared.IDFromString(uid.String())
	if err != nil {
		return fmt.Errorf("%w: invalid user id", shared.ErrValidation)
	}
	m, err := s.membershipReader.GetMembership(ctx, u, t)
	if err != nil {
		if shared.IsNotFound(err) {
			return nil // not a member: ensureTenantMember refuses it
		}
		return fmt.Errorf("load membership: %w", err)
	}
	if m == nil || !m.IsExternal() {
		return nil
	}
	if r.ID() == roledom.OwnerRoleID {
		return ErrExternalRoleCeiling
	}
	// The trust with the member's home may cap them.
	if m.HomeTenantID() != nil && s.externalCeiling != nil {
		ceiling, cerr := s.externalCeiling(ctx, t, *m.HomeTenantID())
		if cerr != nil {
			return fmt.Errorf("load the trust ceiling: %w", cerr)
		}
		if ceiling != "" && privileged {
			return ErrExternalRoleCeiling
		}
		if ceiling == "viewer" && r.ID() != roledom.ViewerRoleID {
			return ErrExternalViewerCeiling
		}
	}
	if privileged && s.stepUp != nil {
		return s.stepUp.RequireRecentAuth(ctx, actorID)
	}
	return nil
}

// capServiceAccount holds a service account to its own ceiling.
func (s *RoleService) capServiceAccount(ctx context.Context, uid roledom.ID, r *roledom.Role) error {
	if s.serviceAccounts == nil || (r.ID() != roledom.OwnerRoleID && r.ID() != roledom.AdminRoleID && !r.HasFullDataAccess() &&
		!slices.ContainsFunc(r.Permissions(), permission.PersonOnly)) {
		return nil
	}
	svc, err := s.serviceAccounts.IsServiceAccount(ctx, asSharedID(uid))
	if err != nil {
		return fmt.Errorf("check service account: %w", err)
	}
	if svc {
		return ErrServiceAccountRoleCeiling
	}
	return nil
}

// ErrServiceAccountRoleCeiling refuses the owner or administrator role, or a
// role with full data access or a permission only a person holds, for a service
// account.
var ErrServiceAccountRoleCeiling = fmt.Errorf("%w: a service account cannot be an owner or administrator, have full data access or manage AI", ErrGrantForbidden)

// SetServiceAccountReader wires the check that applies the service-account
// role ceiling.
func (s *RoleService) SetServiceAccountReader(r serviceAccountReader) { s.serviceAccounts = r }

type serviceAccountReader interface {
	IsServiceAccount(ctx context.Context, userID shared.ID) (bool, error)
	// RoleHasServiceAccountHolder reports whether a service account holds the
	// role, directly or through a team.
	RoleHasServiceAccountHolder(ctx context.Context, tenantID, roleID shared.ID) (bool, error)
	// TakesBuiltInRoles reports whether the user is a service account of the
	// tenant that is not an AI agent.
	TakesBuiltInRoles(ctx context.Context, tenantID, userID shared.ID) (bool, error)
	// GiveBuiltInRole stores one of the system roles a service account may
	// hold. It answers false, and stores nothing, unless the account is one
	// TakesBuiltInRoles accepts, read in the same transaction.
	GiveBuiltInRole(ctx context.Context, tenantID, userID, roleID shared.ID, by *shared.ID) (bool, error)
	// TakeBuiltInRole is the reverse: account as for GiveBuiltInRole, removed
	// when the account held the role.
	TakeBuiltInRole(ctx context.Context, tenantID, userID, roleID shared.ID) (account, removed bool, err error)
}

// allowSystemRole decides whether system role rid may be changed for user uid
// here: only the ones a service account may hold, and only for a service
// account. Everybody else gets the answer of refuseSystemRole, so it does not
// tell whether the id exists or belongs to another organization. The write
// asks the same question again in its transaction. builtIn is false for a
// custom role, which every member may hold.
func (s *RoleService) allowSystemRole(ctx context.Context, tid, uid, rid roledom.ID) (builtIn bool, err error) {
	if !roledom.IsSystemRoleID(rid) {
		return false, nil
	}
	if s.serviceAccounts == nil || !roledom.IsServiceAccountRoleID(rid) {
		return false, refuseSystemRole(rid)
	}
	ok, err := s.serviceAccounts.TakesBuiltInRoles(ctx, asSharedID(tid), asSharedID(uid))
	if err != nil {
		return false, err
	}
	if !ok {
		return false, refuseSystemRole(rid)
	}
	return true, nil
}

// storeRole writes the grant of role rid to user uid.
func (s *RoleService) storeRole(ctx context.Context, tid, uid, rid roledom.ID, by *roledom.ID, builtIn bool) error {
	if !builtIn {
		if err := s.roleRepo.AssignRole(ctx, tid, uid, rid, by); err != nil {
			return fmt.Errorf("failed to assign role: %w", err)
		}
		return nil
	}
	var giver *shared.ID
	if by != nil {
		id := asSharedID(*by)
		giver = &id
	}
	ok, err := s.serviceAccounts.GiveBuiltInRole(ctx, asSharedID(tid), asSharedID(uid), asSharedID(rid), giver)
	if err != nil {
		return fmt.Errorf("failed to assign role: %w", err)
	}
	if !ok {
		return refuseSystemRole(rid)
	}
	return nil
}

// deleteRole takes role rid from user uid.
func (s *RoleService) deleteRole(ctx context.Context, tid, uid, rid roledom.ID, builtIn bool) error {
	var err error
	if builtIn {
		var account, removed bool
		account, removed, err = s.serviceAccounts.TakeBuiltInRole(ctx, asSharedID(tid), asSharedID(uid), asSharedID(rid))
		if err == nil && !account {
			return refuseSystemRole(rid)
		}
		if err == nil && !removed {
			err = roledom.ErrUserRoleNotFound
		}
	} else {
		err = s.roleRepo.RemoveRole(ctx, tid, uid, rid)
	}
	if errors.Is(err, roledom.ErrUserRoleNotFound) {
		return fmt.Errorf("%w: user does not have this role", shared.ErrValidation)
	}
	if err != nil {
		return fmt.Errorf("failed to remove role: %w", err)
	}
	return nil
}

// ErrExternalViewerCeiling refuses more than viewer for an external member
// whose home organization's trust caps them at viewer.
var ErrExternalViewerCeiling = fmt.Errorf("%w: the trust with this member's organization allows the viewer role only", ErrGrantForbidden)

// SetExternalRoleCeiling wires the trust ceiling for external members:
// ceiling returns "viewer" or "member" for members homed in home under an
// active trust, and "" when no trust caps them.
func (s *RoleService) SetExternalRoleCeiling(ceiling func(ctx context.Context, host, home shared.ID) (string, error)) {
	s.externalCeiling = ceiling
}

// ErrAdminPromotionOwnerOnly is returned when someone other than an owner tries
// to make a user an administrator.
var ErrAdminPromotionOwnerOnly = fmt.Errorf("%w: only the organization owner can make someone an administrator", ErrGrantForbidden)

// rejectAdminOnlyPermissions refuses a custom-role permission set that carries
// a permission only the system owner and admin roles may hold.
func rejectAdminOnlyPermissions(perms []string) error {
	for _, p := range perms {
		if permission.IsAdminOnly(p) {
			return fmt.Errorf("%w: %s is reserved for owners and administrators and cannot be put on a custom role", shared.ErrValidation, p)
		}
	}
	return nil
}

// authorizeAdminPromotion checks that the actor may give user uid the role set
// newRoles as far as the system admin and owner roles are concerned: if the
// set adds the admin role to a user who does not hold it yet, the actor must
// be an owner (only an owner may grant the owner role at all, mayGrant), and
// making someone an administrator or an owner needs the actor's recent
// re-authentication (step-up). A system path (no actor: SCIM, SSO, invitation
// acceptance without an inviter) is bounded by its own rules and is not
// checked here.
func (s *RoleService) authorizeAdminPromotion(ctx context.Context, a grantActor, tid, uid roledom.ID, newRoles []roledom.ID) error {
	if a.system {
		return nil
	}
	addsAdmin, addsOwner := false, false
	for _, id := range newRoles {
		switch id {
		case roledom.AdminRoleID:
			addsAdmin = true
		case roledom.OwnerRoleID:
			addsOwner = true
		}
	}
	if !addsAdmin && !addsOwner {
		return nil
	}
	isOwner, isAdmin, err := s.holdsPrivilegedRoles(ctx, tid, uid)
	if err != nil {
		return err
	}
	promotesAdmin, promotesOwner := addsAdmin && !isAdmin, addsOwner && !isOwner
	if !promotesAdmin && !promotesOwner {
		return nil
	}
	if promotesAdmin && !a.owner {
		return ErrAdminPromotionOwnerOnly
	}
	if s.stepUp != nil {
		return s.stepUp.RequireRecentAuth(ctx, a.id)
	}
	return nil
}

// authorizePrivilegedGrant requires the acting user's recent re-authentication
// when roles contains a privileged custom role (permission.IsPrivilegedRole)
// that user uid does not hold yet. The system admin and owner roles are
// handled by authorizeAdminPromotion; a system path (no actor) is bounded by
// its own rules.
func (s *RoleService) authorizePrivilegedGrant(ctx context.Context, a grantActor, tid, uid roledom.ID, roles []*roledom.Role) error {
	if a.system || s.stepUp == nil {
		return nil
	}
	privileged := make([]*roledom.Role, 0, len(roles))
	for _, r := range roles {
		if roledom.IsSystemRoleID(r.ID()) || !permission.IsStepUpGradeRole(r.Permissions(), r.HasFullDataAccess()) {
			continue
		}
		privileged = append(privileged, r)
	}
	if len(privileged) == 0 {
		return nil
	}
	current, err := s.roleRepo.GetUserRoles(ctx, tid, uid)
	if err != nil {
		return fmt.Errorf("load user roles: %w", err)
	}
	held := make(map[roledom.ID]bool, len(current))
	for _, r := range current {
		held[r.ID()] = true
	}
	for _, r := range privileged {
		if !held[r.ID()] {
			return s.stepUp.RequireRecentAuth(ctx, a.id)
		}
	}
	return nil
}

// holdsPrivilegedRoles reports whether the user currently holds the owner role
// and whether they hold the system admin role.
func (s *RoleService) holdsPrivilegedRoles(ctx context.Context, tid, uid roledom.ID) (owner, admin bool, err error) {
	roles, err := s.roleRepo.GetUserRoles(ctx, tid, uid)
	if err != nil {
		return false, false, fmt.Errorf("load user roles: %w", err)
	}
	for _, r := range roles {
		switch r.ID() {
		case roledom.OwnerRoleID:
			owner = true
		case roledom.AdminRoleID:
			admin = true
		}
	}
	return owner, admin, nil
}

// isMembershipOwner reports whether the user is the tenant's owner by
// membership. False when no membership reader is wired.
func (s *RoleService) isMembershipOwner(ctx context.Context, tid, uid roledom.ID) bool {
	if s.membershipReader == nil {
		return false
	}
	t, err := shared.IDFromString(tid.String())
	if err != nil {
		return false
	}
	u, err := shared.IDFromString(uid.String())
	if err != nil {
		return false
	}
	m, err := s.membershipReader.GetMembership(ctx, u, t)
	return err == nil && m != nil && m.IsOwner()
}

// authorizeRoleSetChange checks a change of user uid's role set to keepsOwner
// (whether the new set still contains the owner role) by actor a.
func (s *RoleService) authorizeRoleSetChange(ctx context.Context, a grantActor, tid, uid roledom.ID, keepsOwner bool) error {
	targetOwner, targetAdmin, err := s.holdsPrivilegedRoles(ctx, tid, uid)
	if err != nil {
		return err
	}
	if targetOwner && !a.owner && !a.system {
		return fmt.Errorf("%w: only an owner can change an owner's roles", ErrGrantForbidden)
	}
	if targetAdmin && !a.owner && !a.system && a.id != uid.String() {
		return fmt.Errorf("%w: only an owner can change another administrator's roles", ErrGrantForbidden)
	}
	if !keepsOwner && s.isMembershipOwner(ctx, tid, uid) {
		return fmt.Errorf("%w: the organization's owner keeps the owner role; to hand it over, use Transfer ownership on the Members page (POST /api/v1/organization/ownership-transfer)", shared.ErrValidation)
	}
	return nil
}

// AuthorizeAccountAction checks that actorID may act on targetUserID's account
// in ways that amount to taking it over, such as issuing a set-password link
// for an account that has never signed in. The actor must be able to grant
// every role the target holds, and a target holding the owner or admin system
// role needs an owner. An empty actorID is a system path (the platform
// console) and is allowed.
func (s *RoleService) AuthorizeAccountAction(ctx context.Context, tenantID, actorID, targetUserID string) error {
	if actorID == "" {
		return nil
	}
	tid, err := roledom.ParseID(tenantID)
	if err != nil {
		return fmt.Errorf("%w: invalid tenant id format", shared.ErrValidation)
	}
	uid, err := roledom.ParseID(targetUserID)
	if err != nil {
		return fmt.Errorf("%w: invalid user id format", shared.ErrValidation)
	}
	actor, err := s.loadGrantActor(ctx, tid, actorID)
	if err != nil {
		return err
	}
	roles, err := s.roleRepo.GetUserRoles(ctx, tid, uid)
	if err != nil {
		return fmt.Errorf("load target roles: %w", err)
	}
	for _, r := range roles {
		if (r.ID() == roledom.OwnerRoleID || r.ID() == roledom.AdminRoleID) && !actor.owner {
			return fmt.Errorf("%w: only an owner can act on an owner's or administrator's account", ErrGrantForbidden)
		}
		if err := actor.mayGrant(r); err != nil {
			return err
		}
	}
	return nil
}
