package finding

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The limits of a change of many findings hold in the service, whoever calls
// it: above the ceiling nothing is read or written, a confirmed change passes
// the ceiling but not the hourly budget, and a call that says nothing about
// limits is limited.
func TestBulkLimit_HoldsInTheService(t *testing.T) {
	tenantID := shared.NewID()
	f, g := mkFinding(t, tenantID, vulnerability.FindingSourceDAST), mkFinding(t, tenantID, vulnerability.FindingSourceDAST)
	ids := []string{f.ID().String(), g.ID().String()}
	repo := &methodStubRepo{bulkStubRepo: bulkStubRepo{byID: map[string]*vulnerability.Finding{ids[0]: f, ids[1]: g}}}
	svc := newBulkTestService(repo)
	guard := NewBulkGuard(BulkGuardConfig{SizeCeiling: 1, HourlyBudget: 3, Now: fixedClock(time.Now())})
	svc.SetBulkGuard(guard)
	change := func(l BulkLimit) error {
		_, err := svc.BulkUpdateFindingsStatus(context.Background(), tenantID.String(), BulkUpdateStatusInput{
			FindingIDs: ids, Status: vulnerability.FindingStatusConfirmed.String(), ActorID: shared.NewID().String(), HasStatusPermission: true, BulkLimit: l,
		})
		return err
	}

	if err := change(BulkLimit{}); !errors.Is(err, ErrBulkTooLarge) || !IsBulkLimitError(err) {
		t.Fatalf("two findings over a ceiling of one: %v", err)
	}
	// What the caller of the API reads: the limit's sentence and nothing else.
	if e := apierror.FromServiceError(change(BulkLimit{}), "Finding"); e.Status != http.StatusBadRequest || e.Code != apierror.CodeBadRequest || !strings.HasPrefix(e.Message, "bulk request exceeds size ceiling") {
		t.Fatalf("the answer: %d %q", e.Status, e.Message)
	}
	if _, err := svc.BulkAssignFindings(context.Background(), tenantID.String(), BulkAssignInput{FindingIDs: ids, UserID: shared.NewID().String()}); !errors.Is(err, ErrBulkTooLarge) {
		t.Fatalf("assigning two findings over a ceiling of one: %v", err)
	}
	if len(repo.written) != 0 || guard.UsageThisHour(tenantID) != 0 {
		t.Fatalf("a refused change wrote %v and used %d", repo.written, guard.UsageThisHour(tenantID))
	}
	if err := change(BulkLimit{CountedElsewhere: true}); err != nil || guard.UsageThisHour(tenantID) != 0 {
		t.Fatalf("a change counted elsewhere: %v, used %d", err, guard.UsageThisHour(tenantID))
	}
	if err := change(BulkLimit{OperatorApproved: true}); err != nil || guard.UsageThisHour(tenantID) != 2 {
		t.Fatalf("a confirmed change: %v, used %d", err, guard.UsageThisHour(tenantID))
	}
	if err := change(BulkLimit{OperatorApproved: true}); !errors.Is(err, ErrBulkBudgetExceeded) {
		t.Fatalf("over the hourly budget: %v", err)
	}
	// Another organization has its own budget.
	if _, err := svc.BulkUpdateFindingsStatus(context.Background(), shared.NewID().String(), BulkUpdateStatusInput{
		FindingIDs: ids[:1], Status: vulnerability.FindingStatusConfirmed.String(), HasStatusPermission: true,
	}); IsBulkLimitError(err) {
		t.Fatalf("another organization: %v", err)
	}
}

// Many reviewers count like many assignments, and a person without the right
// uses nothing of the organization's budget.
func TestBulkLimit_CountsReviewers(t *testing.T) {
	tenantID, me := shared.NewID(), shared.NewID()
	ids := []string{shared.NewID().String(), shared.NewID().String()}
	svc := newBulkTestService(&methodStubRepo{bulkStubRepo: bulkStubRepo{byID: map[string]*vulnerability.Finding{}}})
	guard := NewBulkGuard(BulkGuardConfig{SizeCeiling: 1, HourlyBudget: 3, Now: fixedClock(time.Now())})
	svc.SetBulkGuard(guard)
	give := func(c ReviewerChange, l BulkLimit) error {
		c.To, c.By, c.BulkLimit = &me, me, l
		_, err := svc.BulkSetReviewer(context.Background(), tenantID.String(), ids, c)
		return err
	}
	may := ReviewerChange{MayVerify: true, MayAssign: true}

	if err := give(may, BulkLimit{}); !errors.Is(err, ErrBulkTooLarge) {
		t.Fatalf("two findings over a ceiling of one: %v", err)
	}
	if err := give(ReviewerChange{}, BulkLimit{OperatorApproved: true}); !errors.Is(err, shared.ErrForbidden) || guard.UsageThisHour(tenantID) != 0 {
		t.Fatalf("without the right: %v, used %d", err, guard.UsageThisHour(tenantID))
	}
	if err := give(may, BulkLimit{CountedElsewhere: true}); IsBulkLimitError(err) || guard.UsageThisHour(tenantID) != 0 {
		t.Fatalf("counted elsewhere: %v, used %d", err, guard.UsageThisHour(tenantID))
	}
	if err := give(may, BulkLimit{OperatorApproved: true}); IsBulkLimitError(err) || guard.UsageThisHour(tenantID) != 2 {
		t.Fatalf("a confirmed change: %v, used %d", err, guard.UsageThisHour(tenantID))
	}
	if err := give(may, BulkLimit{OperatorApproved: true}); !errors.Is(err, ErrBulkBudgetExceeded) {
		t.Fatalf("over the hourly budget: %v", err)
	}
}

func TestStatusStepUp(t *testing.T) {
	for _, st := range vulnerability.AllFindingStatuses() {
		for n, want := range map[int]stepup.Tier{0: stepup.TierSensitive, 1: stepup.TierRoutine, 2: stepup.TierSensitive} {
			tier, needed := StatusStepUp(st, n)
			if needed != st.IsClosed() || needed && tier != want {
				t.Errorf("%s for %d findings: %q, %v", st, n, tier, needed)
			}
		}
	}
}
