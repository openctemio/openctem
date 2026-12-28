package scope

// Who can approve an exclusion that waits.

import (
	"context"
	"fmt"
	"slices"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// approversOfExclusions answers the organization's exclusion approvers and,
// for each exclusion, those of them who can approve it: they see everything
// it matches and did not ask for it. For those of which the reader misses some
// (missing; nil to send notices, which no reader sees) only people with access
// to all assets are named. ok is false without a directory.
func (s *Service) approversOfExclusions(ctx context.Context, tenantID shared.ID, exclusions []*scopedom.Exclusion, missing []bool) (all []scopedom.Approver, able [][]scopedom.Approver, ok bool, err error) {
	dir, ok := s.approvers.(ExclusionApproverDirectory)
	if !ok {
		return nil, nil, false, nil
	}
	if all, err = dir.ExclusionApprovers(ctx, tenantID); err != nil {
		return nil, nil, true, fmt.Errorf("list exclusion approvers: %w", err)
	}
	requesters := s.closingRequesters(ctx, tenantID, requesterScopes{}, exclusions)
	reach, full := make([]entryReach, len(exclusions)), make([]bool, len(exclusions))
	for i, e := range exclusions {
		reach[i], full[i] = exclusionReach(e), requesters[i].waits || (len(missing) > 0 && missing[i])
	}
	able, err = s.approversOf(ctx, tenantID, reach, full, make([]bool, len(exclusions)), all)
	if err != nil {
		return nil, nil, true, fmt.Errorf("data scope of the exclusion approvers: %w", err)
	}
	for i, e := range exclusions {
		able[i] = slices.DeleteFunc(slices.Clone(able[i]), func(a scopedom.Approver) bool { return a.UserID == e.CreatedBy() })
	}
	return all, able, true, nil
}

// WaitingExclusionApprovers answers who can approve at least one of the
// exclusions that wait, in the directory's order, as the caller may know it
// (callerMissesSome). waits is false when none
// of them waits, or when nobody can be named.
func (s *Service) WaitingExclusionApprovers(ctx context.Context, tenantID string, exclusions []*scopedom.Exclusion) (people []scopedom.Approver, waits bool, err error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, false, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	pending := make([]*scopedom.Exclusion, 0, len(exclusions))
	for _, e := range exclusions {
		if e != nil && e.IsPending() && e.TenantID() == tid {
			pending = append(pending, e)
		}
	}
	if len(pending) == 0 {
		return nil, false, nil
	}
	reach := make([]entryReach, len(pending))
	for i, e := range pending {
		reach[i] = exclusionReach(e)
	}
	all, able, ok, err := s.approversOfExclusions(ctx, tid, pending, s.callerMissesSome(ctx, tid, reach))
	if err != nil || !ok {
		return nil, false, err
	}
	can := map[string]bool{}
	for _, list := range able {
		for _, a := range list {
			can[a.UserID] = true
		}
	}
	for _, a := range all {
		if can[a.UserID] {
			people = append(people, a)
		}
	}
	return people, true, nil
}
