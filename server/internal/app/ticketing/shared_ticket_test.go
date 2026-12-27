package ticketing

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// issueFindings are the findings of one GitHub issue.
type issueFindings struct {
	fakeFindingRepo
	rows    []*vulnerability.Finding
	listErr error
	readErr error
}

func (r *issueFindings) GetByIDs(_ context.Context, _ shared.ID, ids []shared.ID) ([]*vulnerability.Finding, error) {
	var out []*vulnerability.Finding
	for _, f := range r.rows {
		if slices.Contains(ids, f.ID()) {
			out = append(out, f)
		}
	}
	return out, r.readErr
}

func (r *issueFindings) ListIDsByWorkItemURI(context.Context, shared.ID, string, int) ([]shared.ID, error) {
	ids := make([]shared.ID, 0, len(r.rows))
	for _, f := range r.rows {
		ids = append(ids, f.ID())
	}
	return ids, r.listErr
}

// An issue several findings share is closed when the last of them is.
func TestSyncFindingStatus_SharedIssue(t *testing.T) {
	tenantID := shared.NewID()
	now := time.Now().UTC()
	on := func(status vulnerability.FindingStatus, reason vulnerability.ClosureReason) *vulnerability.Finding {
		return vulnerability.ReconstituteFinding(vulnerability.FindingData{
			ID: shared.NewID(), TenantID: tenantID, AssetID: shared.NewID(),
			Source: vulnerability.FindingSourceDAST, ToolName: "tool", Severity: vulnerability.SeverityHigh,
			Message: "m", Status: status, ClosureReason: string(reason),
			WorkItemURIs:    []string{"https://github.com/octo/repo/issues/7"},
			FirstDetectedAt: now, LastSeenAt: now, CreatedAt: now, UpdatedAt: now,
		})
	}
	const (
		fixed      = vulnerability.ClosureReasonFixed
		outOfScope = vulnerability.ClosureReasonOutOfScope
	)
	resolved := vulnerability.FindingStatusResolved
	down := errors.New("database is away")
	for name, tc := range map[string]struct {
		pushed, other    *vulnerability.Finding
		listErr, readErr error
		state            string // "" = not touched
		fails            bool
	}{
		"another is open":             {pushed: on(resolved, fixed), other: on(vulnerability.FindingStatusConfirmed, "")},
		"another waits for its check": {pushed: on(resolved, fixed), other: on(vulnerability.FindingStatusFixApplied, "")},
		"the ticket of a duplicate belongs to the survivor": {pushed: on(vulnerability.FindingStatusDuplicate, ""),
			other: on(vulnerability.FindingStatusInProgress, "")},
		"the last one closes":                  {pushed: on(resolved, fixed), other: on(vulnerability.FindingStatusFalsePositive, ""), state: "closed"},
		"out of scope last, another was fixed": {pushed: on(resolved, outOfScope), other: on(resolved, fixed), state: "closed"},
		"out of scope, nothing was fixed":      {pushed: on(resolved, outOfScope), other: on(vulnerability.FindingStatusFalsePositive, "")},
		"the list fails":                       {pushed: on(resolved, fixed), other: on(resolved, fixed), listErr: down, fails: true},
		"the read fails":                       {pushed: on(resolved, fixed), other: on(resolved, fixed), readErr: down, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := &issueFindings{rows: []*vulnerability.Finding{tc.pushed, tc.other}, listErr: tc.listErr, readErr: tc.readErr}
			r.finding = tc.pushed
			ic := &fakeIssueCreator{}
			s := newService(t, &r.fakeFindingRepo, &fakeIntegrationRepo{list: []*integration.Integration{connectedGitHubIntegration(t, tenantID)}}, ic)
			s.findingRepo = r
			s.SetWorkItemFindingLister(r)
			if err := s.SyncFindingStatus(context.Background(), tenantID, tc.pushed.ID()); (err != nil) != tc.fails {
				t.Fatalf("err = %v", err)
			}
			if ic.gotState != tc.state {
				t.Fatalf("issue set to %q, want %q", ic.gotState, tc.state)
			}
		})
	}
}
