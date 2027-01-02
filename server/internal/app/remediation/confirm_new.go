package remediation

import (
	"context"
	"errors"
	"slices"
	"sort"

	finding "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ConfirmedNew is what "confirm them too" did for the work just given out.
type ConfirmedNew struct {
	Confirmed int
	// NotConfirmed counts the findings left new, by reason code.
	NotConfirmed map[string]int
}

// ConfirmNew confirms the new findings of a task in the name of the person who
// gives the work, who holds findings:status (the caller checks it before it
// writes anything). only narrows it to the findings just handed over. Each
// finding is decided by the same move as a status change to confirmed.
func (s *TaskService) ConfirmNew(ctx context.Context, tenantID, taskID shared.ID, only []shared.ID, actor *shared.ID) (*ConfirmedNew, error) {
	out := &ConfirmedNew{NotConfirmed: map[string]int{}}
	if s.claimer == nil || actor == nil {
		return nil, ErrMarkFixedUnavailable
	}
	// Never more than the caller may see.
	if _, err := s.writableTask(ctx, tenantID, taskID); err != nil {
		if errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrNotFound) {
			return out, nil
		}
		return nil, err
	}
	ids, err := s.repo.NewPrimaryIDs(ctx, tenantID, taskID)
	if err != nil {
		return nil, err
	}
	strs := make([]string, 0, len(ids))
	for _, id := range ids {
		if only == nil || slices.Contains(only, id) {
			strs = append(strs, id.String())
		}
	}
	if len(strs) == 0 {
		return out, nil
	}
	sort.Strings(strs)
	// Over the bulk limit nothing is confirmed, and the answer says so.
	if s.guard != nil && s.guard.CheckBulk(ctx, tenantID, len(strs), false) != nil {
		out.NotConfirmed["bulk_limit"] = len(strs)
		return out, nil //nolint:nilerr // over the limit is an answer, not a failure
	}
	res, err := s.claimer.BulkUpdateFindingsStatus(ctx, tenantID.String(), finding.BulkUpdateStatusInput{
		FindingIDs: strs, Status: string(vulnerability.FindingStatusConfirmed), ActorID: actor.String(),
		HasStatusPermission: true, BulkLimit: finding.BulkLimit{CountedElsewhere: true},
	})
	if err != nil {
		return nil, err
	}
	out.Confirmed = res.Updated
	for _, row := range res.Rows {
		if row.Outcome == finding.BulkRowSkipped || row.Outcome == finding.BulkRowFailed || row.Outcome == "conflict" {
			out.NotConfirmed[row.Code]++
		}
	}
	return out, nil
}
