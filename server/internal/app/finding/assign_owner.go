package finding

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	lc "github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Why one finding is not given to the owner of its asset.
var (
	ErrOwnerAlreadyAssigned = shared.NewDomainError("FINDING_ALREADY_ASSIGNED", "the finding is assigned already", shared.ErrConflict)
	ErrOwnerFindingClosed   = shared.NewDomainError("FINDING_CLOSED", "a closed finding is not assigned", shared.ErrConflict)
	ErrOwnerNone            = shared.NewDomainError("ASSET_WITHOUT_OWNER", "the asset has no owner", shared.ErrConflict)
	ErrOwnerSeveral         = shared.NewDomainError("ASSET_WITH_SEVERAL_OWNERS", "the asset has more than one owner", shared.ErrConflict)
)

// OwnerAssignment is what "assign to asset owners" does with one finding:
// exactly one of UserID and GroupID is set.
type OwnerAssignment struct {
	UserID  *shared.ID
	GroupID *shared.ID
	// GroupName is the name of the team.
	GroupName string
	// StartsWork: the finding moves to in progress with the assignment.
	StartsWork bool
	// TeamHasIt: the team has the finding already, so nothing is written.
	TeamHasIt bool

	level string
}

// PlanOwnerAssignment says whom AssignToAssetOwner would give the finding to,
// and changes nothing. as is the status the finding will have by then; empty
// for the one it has.
func (s *FindingActionsService) PlanOwnerAssignment(ctx context.Context, tenantID, assignerID, findingID string, as vulnerability.FindingStatus) (*OwnerAssignment, error) {
	tid, aid, fid, err := ownerAssignmentIDs(tenantID, assignerID, findingID)
	if err != nil {
		return nil, err
	}
	f, err := s.unassignedOpenFinding(ctx, tid, fid)
	if err != nil {
		return nil, err
	}
	if as != "" && as != f.Status() {
		if err := f.TransitionStatus(as, "", nil); err != nil { // f is thrown away
			return nil, err
		}
	}
	cands, candsErr := s.lifecycleCandidates(ctx, tid)
	return s.ownerAssignmentOf(ctx, tid, aid, f, cands, candsErr)
}

// AssignToAssetOwner is AutoAssignToOwners for one finding, through the same
// functions. It says why a finding stays, and does not choose one of several
// owners.
func (s *FindingActionsService) AssignToAssetOwner(ctx context.Context, tenantID, assignerID, findingID string) (*OwnerAssignment, error) {
	tid, aid, fid, err := ownerAssignmentIDs(tenantID, assignerID, findingID)
	if err != nil {
		return nil, err
	}
	ctx = vulnerability.NarrowAIChange(ctx, fid)
	ctx, sendNotices := GatherStatusNotices(ctx)
	defer sendNotices()
	var moves []vulnerability.StatusMove
	var given []*vulnerability.Finding
	to, err := vulnerability.RetryOnFindingConflict(ctx, func() (*OwnerAssignment, error) {
		f, err := s.unassignedOpenFinding(ctx, tid, fid)
		if err != nil {
			return nil, err
		}
		cands, candsErr := s.lifecycleCandidates(ctx, tid)
		to, err := s.ownerAssignmentOf(ctx, tid, aid, f, cands, candsErr)
		if err != nil {
			return nil, err
		}
		if to.UserID != nil {
			to.StartsWork, err = s.assignToOwner(ctx, f, *to.UserID, aid, to.level, cands, candsErr)
			if to.StartsWork {
				moves = append(moves, workStarted(f))
			}
			if err == nil {
				given = append(given, f)
			}
			return to, err
		}
		fga, err := accesscontrol.NewFindingGroupAssignment(tid, fid, *to.GroupID, nil)
		if err != nil {
			return nil, err
		}
		n, err := s.accessCtrlRepo.BulkCreateFindingGroupAssignments(ctx, []*accesscontrol.FindingGroupAssignment{fga})
		to.TeamHasIt = n == 0
		return to, err
	})
	s.afterMoves(ctx, tid, assignerID, moves)
	s.afterAssigned(ctx, assignerID, given)
	return to, err
}

func ownerAssignmentIDs(tenantID, assignerID, findingID string) (tid, aid, fid shared.ID, err error) {
	for _, p := range []struct {
		to   *shared.ID
		from string
		name string
	}{{&tid, tenantID, "tenant id"}, {&aid, assignerID, "assigner id"}, {&fid, findingID, "finding id"}} {
		if *p.to, err = shared.IDFromString(p.from); err != nil {
			return tid, aid, fid, fmt.Errorf("%w: invalid %s", shared.ErrValidation, p.name)
		}
	}
	return tid, aid, fid, nil
}

// unassignedOpenFinding reads the finding as AutoAssignToOwners lists it: only
// one the caller may see, and one that is open and that nobody has.
func (s *FindingActionsService) unassignedOpenFinding(ctx context.Context, tid, fid shared.ID) (*vulnerability.Finding, error) {
	filter, err := s.visibleTo(ctx, tid, vulnerability.NewFindingFilter().WithFindingIDs([]string{fid.String()}))
	if err != nil {
		return nil, err
	}
	found, err := s.findingRepo.List(ctx, filter, vulnerability.NewFindingListOptions(), pagination.New(1, 1))
	if err != nil {
		return nil, fmt.Errorf("failed to read the finding: %w", err)
	}
	if len(found.Data) == 0 {
		return nil, shared.ErrNotFound
	}
	f := found.Data[0]
	switch {
	case f.Status().IsClosed():
		return nil, ErrOwnerFindingClosed
	case f.AssignedTo() != nil:
		return nil, ErrOwnerAlreadyAssigned
	}
	return f, nil
}

// ownerAssignmentOf follows the owner chain of the finding's asset.
func (s *FindingActionsService) ownerAssignmentOf(ctx context.Context, tid, assigner shared.ID, f *vulnerability.Finding, cands []lc.Candidate, candsErr error) (*OwnerAssignment, error) {
	chains := map[shared.ID]accesscontrol.AssigneeChain{}
	if err := s.loadAssigneeChains(ctx, tid, []*vulnerability.Finding{f}, chains); err != nil {
		return nil, err
	}
	chain := chains[f.AssetID()]
	to := &OwnerAssignment{}
	to.UserID, to.GroupID, to.level = chain.Pick()
	switch {
	case to.UserID == nil && to.GroupID == nil:
		return nil, ErrOwnerNone
	case chain.PickedSeveral():
		return nil, ErrOwnerSeveral
	case to.UserID != nil:
		to.StartsWork = s.assigningStartsWork(ctx, cands, candsErr, f, assigner)
		return to, nil
	}
	if s.groupRepo != nil {
		g, err := s.groupRepo.GetByTenantAndID(ctx, tid, *to.GroupID)
		if err != nil {
			return nil, fmt.Errorf("failed to read the owning team: %w", err)
		}
		to.GroupName = g.Name()
	}
	teams, err := s.accessCtrlRepo.ListFindingGroupAssignments(ctx, tid, f.ID())
	if err != nil {
		return nil, err
	}
	for _, t := range teams {
		to.TeamHasIt = to.TeamHasIt || t.GroupID() == *to.GroupID
	}
	return to, nil
}
