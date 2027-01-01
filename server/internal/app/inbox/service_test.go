package inbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/finding"
	remediationapp "github.com/openctemio/openctem/server/internal/app/remediation"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/pentest/checklist"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	testTenant = "11111111-1111-1111-1111-111111111111"
	testUser   = "22222222-2222-2222-2222-222222222222"
)

// fakeFindings returns fixed counts and records what it was asked.
type fakeFindings struct {
	quickErr    error
	rowsWithErr bool
	keys        []string
	caller      finding.FilterCaller
	approvalIn  *finding.ApprovalQueueInput
	closureAsks int
	err         error
}

func (f *fakeFindings) IncludeInformational(context.Context, string, *bool) bool { return false }

func (f *fakeFindings) CountQuickViewsOf(_ context.Context, c finding.FilterCaller, _ bool, keys []string) ([]finding.QuickViewCount, error) {
	if f.quickErr != nil && !f.rowsWithErr {
		return nil, f.quickErr
	}
	f.keys, f.caller = keys, c
	if f.err != nil {
		return nil, f.err
	}
	n := map[string]int64{
		vulnerability.QuickViewMyQueue: 5, vulnerability.QuickViewMyTeam: 9,
		vulnerability.QuickViewMyDueSoon: 2, vulnerability.QuickViewMyAcceptedExpiring: 1,
		vulnerability.QuickViewToReview: 4, vulnerability.QuickViewMyQueueToReview: 1,
	}
	out := make([]finding.QuickViewCount, 0, len(keys))
	for _, k := range keys {
		out = append(out, finding.QuickViewCount{Key: k, Count: n[k]})
	}
	return out, f.quickErr
}

func (f *fakeFindings) CountApprovalQueues(_ context.Context, in finding.ApprovalQueueInput) (map[vulnerability.ApprovalQueue]int64, error) {
	f.approvalIn = &in
	// A counter that (wrongly) counted review without the permission must
	// still not reach the response.
	return map[vulnerability.ApprovalQueue]int64{vulnerability.ApprovalQueueReview: 3, vulnerability.ApprovalQueueRequested: 2}, nil
}

func (f *fakeFindings) CountClosureProposals(context.Context, string) (int, error) {
	f.closureAsks++
	return 1, nil
}

type fakeTasks struct {
	in    *remediationapp.ListTasksInput
	count int64
}

func (f *fakeTasks) CountTasks(_ context.Context, in remediationapp.ListTasksInput) (int64, error) {
	f.in = &in
	return f.count, nil
}

type fakeModules map[string]bool

func (m fakeModules) IsReadable(_ context.Context, _, id string) bool { return !m[id] }

func perms(ps ...permission.Permission) func(string) bool {
	return func(p string) bool {
		return slices.ContainsFunc(ps, func(x permission.Permission) bool { return x.String() == p })
	}
}

func val(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func TestSummary_EveryQueueAndTotal(t *testing.T) {
	f, tasks := &fakeFindings{}, &fakeTasks{count: 1}
	s := NewService(f, tasks, nil)
	sum, err := s.Summary(context.Background(), Caller{
		TenantID: testTenant, UserID: testUser,
		Has: perms(permission.FindingsRead, permission.FindingsApprove, permission.FindingsVerify, permission.RemediationRead),
	})
	if err != nil {
		t.Fatal(err)
	}
	q := sum.Queues
	got := []any{val(q.Assigned), val(q.Team), val(q.DueSoon), val(q.Review), val(q.Requested), val(q.Expiring), val(q.Tasks), val(q.ReadyToClose), val(q.ToReview)}
	want := []any{int64(5), int64(9), int64(2), int64(3), int64(2), int64(1), int64(1), int64(1), int64(4)}
	if !slices.Equal(got, want) {
		t.Errorf("queues = %v, want %v", got, want)
	}
	// 5 + 3 + 2 + 1 + 1 + 1 + 4, less the one that is assigned to me and waits
	// for my check: team and due_soon are not in the total.
	if val(sum.Total) != int64(16) {
		t.Errorf("total = %v, want 16", val(sum.Total))
	}
	// Only the finding queues are counted, as the caller.
	views := append(slices.Clone(findingQueueViews), vulnerability.QuickViewToReview, vulnerability.QuickViewMyQueueToReview)
	if !slices.Equal(f.keys, views) || f.caller.UserID != testUser || f.caller.TenantID != testTenant {
		t.Errorf("quick views asked %v as %+v", f.keys, f.caller)
	}
	if f.approvalIn == nil || f.approvalIn.CallerID != testUser || !f.approvalIn.CanApprove {
		t.Errorf("approval queues asked %+v", f.approvalIn)
	}
	// My tasks: the caller's, open states only, as the task list's assignee=me.
	if tasks.in == nil || !tasks.in.Mine || tasks.in.CallerID == nil || tasks.in.CallerID.String() != testUser ||
		!slices.Equal(tasks.in.Filter.States, remediationdom.OpenTaskStates()) {
		t.Errorf("tasks asked %+v", tasks.in)
	}
}

func TestSummary_QueuesFollowPermissions(t *testing.T) {
	cases := []struct {
		name    string
		has     []permission.Permission
		present []string
	}{
		{"reader", []permission.Permission{permission.FindingsRead},
			[]string{"assigned", "team", "due_soon", "requested", "expiring"}},
		{"approver", []permission.Permission{permission.FindingsRead, permission.FindingsApprove},
			[]string{"assigned", "team", "due_soon", "review", "requested", "expiring"}},
		{"verifier", []permission.Permission{permission.FindingsRead, permission.FindingsVerify},
			[]string{"assigned", "team", "due_soon", "requested", "expiring", "ready_to_close", "to_review"}},
		{"tasks only", []permission.Permission{permission.RemediationRead}, []string{"tasks"}},
		// findings:approve alone reads no finding: no review count.
		{"approve without read", []permission.Permission{permission.FindingsApprove, permission.FindingsVerify}, nil},
		{"nothing", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeFindings{}
			sum, err := NewService(f, &fakeTasks{count: 4}, nil).Summary(context.Background(),
				Caller{TenantID: testTenant, UserID: testUser, Has: perms(tc.has...)})
			if err != nil {
				t.Fatal(err)
			}
			q := sum.Queues
			byKey := map[string]*int64{"assigned": q.Assigned, "team": q.Team, "due_soon": q.DueSoon, "review": q.Review,
				"requested": q.Requested, "expiring": q.Expiring, "tasks": q.Tasks, "ready_to_close": q.ReadyToClose, "to_review": q.ToReview}
			var present []string
			for _, k := range []string{"assigned", "team", "due_soon", "review", "requested", "expiring", "tasks", "ready_to_close", "to_review"} {
				if byKey[k] != nil {
					present = append(present, k)
				}
			}
			if !slices.Equal(present, tc.present) {
				t.Errorf("present = %v, want %v", present, tc.present)
			}
			if !slices.Contains(tc.present, "review") && f.approvalIn != nil && f.approvalIn.CanApprove {
				t.Errorf("approval queues counted with CanApprove for a caller without findings:approve")
			}
			if !slices.Contains(tc.present, "ready_to_close") && f.closureAsks != 0 {
				t.Errorf("closure proposals counted for a caller without findings:verify")
			}
			if !slices.Contains(tc.has, permission.FindingsRead) && f.keys != nil {
				t.Errorf("finding queues counted without findings:read")
			}
		})
	}
}

func TestSummary_TasksNeedTheRemediationModule(t *testing.T) {
	tasks := &fakeTasks{count: 4}
	sum, err := NewService(&fakeFindings{}, tasks, fakeModules{moduledom.ModuleRemediation: true}).Summary(context.Background(),
		Caller{TenantID: testTenant, UserID: testUser, Has: perms(permission.RemediationRead)})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Queues.Tasks != nil || tasks.in != nil || val(sum.Total) != int64(0) {
		t.Errorf("tasks counted with the module off: %+v", sum)
	}
}

func TestSummary_NeedsAPerson(t *testing.T) {
	for _, user := range []string{"", "not-a-uuid"} {
		f := &fakeFindings{}
		_, err := NewService(f, &fakeTasks{}, nil).Summary(context.Background(),
			Caller{TenantID: testTenant, UserID: user, IsAdmin: true, Has: perms(permission.FindingsRead)})
		if !errors.Is(err, ErrNoPerson) || !errors.Is(err, shared.ErrValidation) {
			t.Errorf("user %q: err = %v, want ErrNoPerson", user, err)
		}
		if f.keys != nil {
			t.Errorf("user %q: counted before refusing", user)
		}
	}
}

func TestSummary_CountErrorFails(t *testing.T) {
	boom := errors.New("boom")
	_, err := NewService(&fakeFindings{err: boom}, nil, nil).Summary(context.Background(),
		Caller{TenantID: testTenant, UserID: testUser, Has: perms(permission.FindingsRead)})
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want the count error (never a partial summary)", err)
	}
}

// Finding counts that do not come in time are absent and named, never zero,
// the other queues are still counted and there is no total.
func TestSummary_FindingCountsNotInTime(t *testing.T) {
	f := &fakeFindings{quickErr: fmt.Errorf("count: %w", vulnerability.ErrFindingCountTimeout)}
	sum, err := NewService(f, &fakeTasks{count: 1}, nil).Summary(context.Background(), Caller{
		TenantID: testTenant, UserID: testUser,
		Has: perms(permission.FindingsRead, permission.FindingsApprove, permission.RemediationRead),
	})
	if err != nil {
		t.Fatal(err)
	}
	q := sum.Queues
	if q.Assigned != nil || q.Team != nil || q.DueSoon != nil || q.Expiring != nil {
		t.Errorf("finding queues = %v %v %v %v, want absent", val(q.Assigned), val(q.Team), val(q.DueSoon), val(q.Expiring))
	}
	if val(q.Requested) != int64(2) || val(q.Review) != int64(3) || val(q.Tasks) != int64(1) {
		t.Errorf("requested %v review %v tasks %v, want 2 3 1", val(q.Requested), val(q.Review), val(q.Tasks))
	}
	if !slices.Equal(sum.NotCounted, []string{"assigned", "team", "due_soon", "expiring"}) {
		t.Errorf("not counted = %v", sum.NotCounted)
	}
	if sum.Total != nil {
		t.Errorf("total = %d, want none: a sum with parts missing is too small", *sum.Total)
	}
}

// Views that come beside a timeout hold no counts: they must not be read.
func TestSummary_FindingCountsNotInTime_IgnoresViewsGivenWithTheError(t *testing.T) {
	f := &fakeFindings{quickErr: vulnerability.ErrFindingCountTimeout, rowsWithErr: true}
	sum, err := NewService(f, nil, nil).Summary(context.Background(), Caller{
		TenantID: testTenant, UserID: testUser, Has: perms(permission.FindingsRead),
	})
	if err != nil {
		t.Fatal(err)
	}
	q := sum.Queues
	if q.Assigned != nil || q.Team != nil || q.DueSoon != nil || q.Expiring != nil || sum.Total != nil {
		t.Errorf("figures from an uncounted answer: %v %v %v %v", val(q.Assigned), val(q.Team), val(q.DueSoon), val(q.Expiring))
	}
}

// Somebody who may verify is told that what waits for their check was not
// counted either.
func TestSummary_ReviewQueueNotInTime(t *testing.T) {
	f := &fakeFindings{quickErr: vulnerability.ErrFindingCountTimeout}
	sum, err := NewService(f, nil, nil).Summary(context.Background(), Caller{
		TenantID: testTenant, UserID: testUser, Has: perms(permission.FindingsRead, permission.FindingsVerify),
	})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Queues.ToReview != nil || !slices.Contains(sum.NotCounted, "to_review") || sum.Total != nil {
		t.Errorf("to_review %v, not counted %v, total %v", val(sum.Queues.ToReview), sum.NotCounted, sum.Total)
	}
}

type fakeChecklists struct{ tenant, user shared.ID }

func (f *fakeChecklists) AssignedOpen(_ context.Context, tenantID, userID shared.ID, _ int) ([]checklist.AssignedChecklist, int64, error) {
	f.tenant, f.user = tenantID, userID
	return []checklist.AssignedChecklist{{CampaignName: "c", ItemsLeft: 12}}, 1, nil
}

// Checklists need what opening and recording need, and the pentest module; the read is
// bound to the caller's organization and user.
func TestChecklistsFollowPermissionAndModule(t *testing.T) {
	ctx := context.Background()
	record := perms(permission.PentestCampaignsRead, permission.PentestFindingsWrite)
	cases := []struct {
		name    string
		has     func(string) bool
		modules fakeModules
		want    bool
	}{
		{"allowed", record, fakeModules{}, true},
		{"may not record", perms(permission.PentestCampaignsRead), fakeModules{}, false},
		{"may not read", perms(permission.PentestFindingsWrite), fakeModules{}, false},
		{"module off", record, fakeModules{moduledom.ModulePentest: true}, false},
	}
	for _, tc := range cases {
		lists := &fakeChecklists{}
		svc := NewService(&fakeFindings{}, nil, tc.modules).WithChecklists(lists)
		c := Caller{TenantID: testTenant, UserID: testUser, Has: tc.has}
		rows, total, err := svc.Checklists(ctx, c)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		sum, err := svc.Summary(ctx, c)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.want {
			if total != 1 || len(rows) != 1 || sum.Queues.Checklists == nil || *sum.Queues.Checklists != 1 {
				t.Errorf("%s: rows %v total %d queue %v, want one", tc.name, rows, total, sum.Queues.Checklists)
			}
			if lists.tenant.String() != testTenant || lists.user.String() != testUser {
				t.Errorf("%s: read for %s %s", tc.name, lists.tenant, lists.user)
			}
		} else if total != 0 || len(rows) != 0 || sum.Queues.Checklists != nil || !lists.tenant.IsZero() {
			t.Errorf("%s: rows %v total %d queue %v, want none and no read", tc.name, rows, total, sum.Queues.Checklists)
		}
	}
	if _, _, err := NewService(&fakeFindings{}, nil, nil).Checklists(ctx, Caller{TenantID: testTenant}); !errors.Is(err, ErrNoPerson) {
		t.Errorf("without a person: %v, want ErrNoPerson", err)
	}
}
