package unit

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	accesscontrolsvc "github.com/openctemio/openctem/server/internal/app/accesscontrol"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/group"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Cached permissions are cleared as soon as a change that takes rights away is
// stored, whatever fails after it.

var errClearTest = errors.New("the database is away")

// clearRecorder records whose cached entries were cleared.
type clearRecorder struct{ users []string }

func (c *clearRecorder) Invalidate(_ context.Context, _, userID string) {
	c.users = append(c.users, userID)
}

type failingKeyRevoker struct{ calls int }

func (f *failingKeyRevoker) RevokeServiceAccountKeys(context.Context, shared.ID, shared.ID, *shared.ID) (int, error) {
	f.calls++
	return 0, errClearTest
}

// losingRoleRepo holds service_accounts:manage until a role is taken away.
type losingRoleRepo struct{ *mockRoleRepo }

func (r *losingRoleRepo) RemoveRole(ctx context.Context, t, u, id role.ID) error {
	r.userPermissions = nil
	return r.mockRoleRepo.RemoveRole(ctx, t, u, id)
}

func (r *losingRoleRepo) SetUserRoles(ctx context.Context, t, u role.ID, ids []role.ID, by *role.ID) error {
	r.userPermissions = nil
	return r.mockRoleRepo.SetUserRoles(ctx, t, u, ids, by)
}

func TestRoleTakenAway_ClearsTheCacheWhenTheKeyRevokeFails(t *testing.T) {
	ctx := context.Background()
	tenantID, userID := role.NewID(), role.NewID()
	for name, change := range map[string]func(*accesscontrolsvc.RoleService, *role.Role) error{
		"one role removed": func(s *accesscontrolsvc.RoleService, r *role.Role) error {
			return s.RemoveRole(ctx, tenantID.String(), userID.String(), r.ID().String(), auditapp.AuditContext{})
		},
		"roles replaced": func(s *accesscontrolsvc.RoleService, r *role.Role) error {
			return s.SetUserRoles(ctx, accesscontrolsvc.SetUserRolesInput{
				TenantID: tenantID.String(), UserID: userID.String(), RoleIDs: []string{r.ID().String()},
			}, "", auditapp.AuditContext{})
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := &losingRoleRepo{newMockRoleRepo()}
			repo.userPermissions = []string{"service_accounts:manage"}
			r := seedCustomRole(repo.mockRoleRepo, tenantID, "analyst", "Analyst", nil)
			cleared, keys := &clearRecorder{}, &failingKeyRevoker{}
			svc := accesscontrolsvc.NewRoleService(repo, nil, logger.NewNop(), accesscontrolsvc.WithRoleMembershipCacheInvalidator(cleared))
			svc.SetServiceKeyRevoker(keys)

			if err := change(svc, r); !errors.Is(err, errClearTest) {
				t.Fatalf("the failed key revoke must be reported, got %v", err)
			}
			if keys.calls != 1 || !slices.Equal(cleared.users, []string{userID.String()}) {
				t.Fatalf("key revokes %d, cleared %v; want 1 and the member", keys.calls, cleared.users)
			}
		})
	}
}

// memberListBindings answers only the member list and the team's roles.
type memberListBindings struct {
	group.RoleBindingRepository
	members []shared.ID
	err     error
}

func (b memberListBindings) ListActiveMemberIDs(context.Context, shared.ID, shared.ID) ([]shared.ID, error) {
	return b.members, b.err
}

func (b memberListBindings) ListGroupRoles(context.Context, shared.ID, shared.ID) ([]group.RoleBinding, error) {
	return nil, nil
}

type writeRecorder struct {
	*mockGroupRepoForBulk
	writes    int
	removeErr error
}

func (r *writeRecorder) Delete(context.Context, shared.ID, shared.ID) error {
	r.writes++
	return nil
}

func (r *writeRecorder) Update(context.Context, *group.Group) error {
	r.writes++
	return nil
}

func (r *writeRecorder) RemoveMember(context.Context, shared.ID, shared.ID) error { return r.removeErr }

func clearingGroupService(repo group.Repository, b group.RoleBindingRepository, c *clearRecorder, opts ...accesscontrolsvc.GroupServiceOption) *accesscontrolsvc.GroupService {
	roles := accesscontrolsvc.NewRoleService(newMockRoleRepo(), nil, logger.NewNop(), accesscontrolsvc.WithRoleMembershipCacheInvalidator(c))
	return accesscontrolsvc.NewGroupService(repo, logger.NewNop(), append(opts, accesscontrolsvc.WithRoleBindings(b, roles))...)
}

// A team is neither deleted nor switched off while its member list cannot be
// read: nobody would know whose cached permissions to clear.
func TestTeamChange_StopsWhenTheMembersCannotBeRead(t *testing.T) {
	ctx := context.Background()
	member := shared.NewID()
	off := false
	for name, change := range map[string]func(*accesscontrolsvc.GroupService, *group.Group, auditapp.AuditContext) error{
		"delete": func(s *accesscontrolsvc.GroupService, g *group.Group, a auditapp.AuditContext) error {
			return s.DeleteGroup(ctx, g.ID().String(), a)
		},
		"switch off": func(s *accesscontrolsvc.GroupService, g *group.Group, a auditapp.AuditContext) error {
			_, err := s.UpdateGroup(ctx, g.ID().String(), accesscontrolsvc.UpdateGroupInput{IsActive: &off}, a)
			return err
		},
	} {
		for _, readErr := range []error{errClearTest, nil} {
			t.Run(name, func(t *testing.T) {
				g, err := group.NewGroup(shared.NewID(), "Team", "team", group.GroupTypeTeam)
				if err != nil {
					t.Fatal(err)
				}
				repo := &writeRecorder{mockGroupRepoForBulk: newMockGroupRepoForBulk()}
				repo.addGroup(g)
				cleared := &clearRecorder{}
				svc := clearingGroupService(repo, memberListBindings{members: []shared.ID{member}, err: readErr}, cleared)

				err = change(svc, g, auditapp.AuditContext{TenantID: g.TenantID().String()})
				if !errors.Is(err, readErr) {
					t.Fatalf("got %v, want %v", err, readErr)
				}
				wantWrites, wantCleared := 1, []string{member.String()}
				if readErr != nil {
					wantWrites, wantCleared = 0, nil
				}
				if repo.writes != wantWrites || !slices.Equal(cleared.users, wantCleared) {
					t.Fatalf("writes %d, cleared %v; want %d and %v", repo.writes, cleared.users, wantWrites, wantCleared)
				}
			})
		}
	}
}

// A membership past its end date gives nothing, so the cache is cleared also
// when the row could not be removed.
func TestExpireMemberships_ClearsTheCacheWhenTheRemovalFails(t *testing.T) {
	for name, tc := range map[string]struct {
		removeErr error
		removed   int
	}{
		"removed":           {nil, 1},
		"removal failed":    {errClearTest, 0},
		"removed meanwhile": {group.ErrMemberNotFound, 0},
	} {
		t.Run(name, func(t *testing.T) {
			user := shared.NewID()
			repo := &writeRecorder{mockGroupRepoForBulk: newMockGroupRepoForBulk(), removeErr: tc.removeErr}
			cleared := &clearRecorder{}
			svc := clearingGroupService(repo, memberListBindings{}, cleared, accesscontrolsvc.WithExpiredMemberLister(
				fakeExpiredLister{items: []group.ExpiredMember{{TenantID: shared.NewID(), GroupID: shared.NewID(), UserID: user, ExpiresAt: time.Now()}}}))

			n, err := svc.ExpireMemberships(context.Background(), time.Now(), 10)
			if err != nil || n != tc.removed || !slices.Equal(cleared.users, []string{user.String()}) {
				t.Fatalf("removed %d, cleared %v (%v); want %d and the member", n, cleared.users, err, tc.removed)
			}
		})
	}
}
