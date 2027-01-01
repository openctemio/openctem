package finding

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/accesscontrol"
	"github.com/openctemio/openctem/server/pkg/domain/durablejob"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// startEffects stands in for VulnerabilityService and notes what it is asked.
type startEffects struct {
	StatusEffects
	batches  [][]vulnerability.StatusMove
	actors   []string
	gathered bool
}

func (e *startEffects) TicketSyncContext(ctx context.Context, tid shared.ID, ids []shared.ID) context.Context {
	for _, id := range ids {
		ctx = durablejob.WithEnqueue(ctx, durablejob.StatusSyncJobs(tid, id)...)
	}
	return ctx
}

func (e *startEffects) AfterStatusMoves(ctx context.Context, _ shared.ID, actor string, moves []vulnerability.StatusMove) int {
	e.batches = append(e.batches, moves)
	e.actors = append(e.actors, actor)
	_, e.gathered = ctx.Value(statusNoticesKey{}).(*gatheredNotices)
	return 0
}

func (e *startEffects) AfterAssigned(context.Context, string, []*vulnerability.Finding) {}

// startRepo notes for which findings each write queues ticket pushes, and
// fails the write of one finding.
type startRepo struct {
	autoAssignFindingRepo
	jobs map[shared.ID][]shared.ID
	fail shared.ID
}

func (r *startRepo) Update(ctx context.Context, f *vulnerability.Finding) error {
	if f.ID() == r.fail {
		return errors.New("write failed")
	}
	for _, j := range durablejob.FromContext(ctx) {
		r.jobs[f.ID()] = append(r.jobs[f.ID()], j.SubjectID)
	}
	return nil
}

func (r *startRepo) List(ctx context.Context, filter vulnerability.FindingFilter, o vulnerability.FindingListOptions, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	return r.autoAssignFindingRepo.List(ctx, filter, o, page)
}

func confirmedFinding(t *testing.T, tid, assetID shared.ID, ticket bool) *vulnerability.Finding {
	t.Helper()
	f := unassignedFinding(t, tid, assetID)
	if err := f.TransitionStatus(vulnerability.FindingStatusConfirmed, "", nil); err != nil {
		t.Fatal(err)
	}
	if ticket {
		f.SetWorkItemURIs([]string{"https://jira.example.com/browse/SEC-1"})
	}
	return f
}

// Work that starts because findings go to their owners has the effects of any
// start, for a list as for one: each page of moves goes to the shared effects
// once, a write queues the ticket pushes of its own finding only, and what did
// not start has no effect.
func TestAutoAssignToOwners_StartedWorkHasTheEffectsOfAStart(t *testing.T) {
	tid, owned, teamOwned := shared.NewID(), shared.NewID(), shared.NewID()
	owner, team, me := shared.NewID(), shared.NewID(), shared.NewID()
	linked, plain := confirmedFinding(t, tid, owned, true), confirmedFinding(t, tid, owned, false)
	second, lost := confirmedFinding(t, tid, owned, true), confirmedFinding(t, tid, owned, true)
	untriaged := unassignedFinding(t, tid, owned)
	toTeam := confirmedFinding(t, tid, teamOwned, true)

	repo := &startRepo{jobs: map[shared.ID][]shared.ID{}, fail: lost.ID()}
	repo.pages = [][]*vulnerability.Finding{{linked, plain, untriaged, toTeam, lost}, {second}, {unassignedFinding(t, tid, owned)}}
	effects := &startEffects{}
	svc := NewFindingActionsService(repo, &stubAccessCtrl{chains: map[shared.ID]accesscontrol.AssigneeChain{
		owned: {PrimaryUser: &owner}, teamOwned: {PrimaryGroup: &team},
	}}, nil, &plainAssetRepo{name: "host-1"}, nil, nil, logger.NewNop())
	svc.SetStatusEffects(effects)

	res, err := svc.AutoAssignToOwners(context.Background(), tid.String(), me.String(), vulnerability.NewFindingFilter())
	if err != nil {
		t.Fatal(err)
	}
	if res.Assigned != 5 || res.Started != 3 || res.ToTeam != 1 {
		t.Fatalf("assigned %d, started %d, to a team %d; want 5, 3, 1", res.Assigned, res.Started, res.ToTeam)
	}
	start := func(f *vulnerability.Finding) vulnerability.StatusMove {
		return vulnerability.StatusMove{FindingID: f.ID(), Old: vulnerability.FindingStatusConfirmed, New: vulnerability.FindingStatusInProgress}
	}
	want := [][]vulnerability.StatusMove{{start(linked), start(plain)}, {start(second)}}
	if !slices.EqualFunc(effects.batches, want, slices.Equal[[]vulnerability.StatusMove]) {
		t.Errorf("moves told = %v, want %v", effects.batches, want)
	}
	if !slices.Equal(effects.actors, []string{me.String(), me.String()}) || !effects.gathered {
		t.Errorf("actors %v, notices gathered %v; want me each time, and one notice for the whole list", effects.actors, effects.gathered)
	}
	for _, f := range []*vulnerability.Finding{linked, second} {
		if got := repo.jobs[f.ID()]; !slices.Equal(got, []shared.ID{f.ID(), f.ID()}) {
			t.Errorf("a linked finding queued pushes for %v, want its own two only", got)
		}
	}
	if len(repo.jobs) != 2 {
		t.Errorf("%d findings queued ticket pushes, want the 2 linked ones that started", len(repo.jobs))
	}
}

// One finding, as an application gives it to its owner.
func TestAssignToAssetOwner_StartedWorkHasTheEffectsOfAStart(t *testing.T) {
	tid, assetID, owner, me := shared.NewID(), shared.NewID(), shared.NewID(), shared.NewID()
	for name, starts := range map[string]bool{"confirmed": true, "new": false} {
		t.Run(name, func(t *testing.T) {
			f := unassignedFinding(t, tid, assetID)
			if starts {
				f = confirmedFinding(t, tid, assetID, true)
			}
			repo := &startRepo{jobs: map[shared.ID][]shared.ID{}}
			repo.pages = [][]*vulnerability.Finding{{f}}
			effects := &startEffects{}
			svc := NewFindingActionsService(repo, &stubAccessCtrl{primary: map[shared.ID]shared.ID{assetID: owner}},
				nil, &plainAssetRepo{name: "host-1"}, nil, nil, logger.NewNop())
			svc.SetStatusEffects(effects)
			to, err := svc.AssignToAssetOwner(context.Background(), tid.String(), me.String(), f.ID().String())
			if err != nil || to.StartsWork != starts {
				t.Fatalf("starts = %+v, err %v", to, err)
			}
			if told := len(effects.batches); (told == 1) != starts || (len(repo.jobs) == 1) != starts {
				t.Errorf("effects ran %d times, %d findings queued pushes; the finding started: %v", told, len(repo.jobs), starts)
			}
		})
	}
}
