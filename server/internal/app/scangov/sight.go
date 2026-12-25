package scangov

// Nobody approves what they cannot see: an approver sees every target of the
// request at the moment of approval. The people a page offers the decision to,
// and the people a notice goes to, follow the same rule.

import (
	"context"
	"fmt"

	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// requireSight refuses the request's caller an approval of targets they
// cannot see. A failed lookup refuses.
func (s *Service) requireSight(ctx context.Context, req *scangov.Request) error {
	if s.scans == nil {
		return fmt.Errorf("%w: scans not wired", shared.ErrInternal)
	}
	sees, err := s.scans.CallerSeesTargets(ctx, req.TenantID, req.Definition)
	if err != nil {
		return fmt.Errorf("read who sees the scan's targets, not approved: %w", err)
	}
	if !sees {
		return scangov.ErrTargetsNotVisible
	}
	return nil
}

// fullAccess reports whether a sees every asset by role.
func fullAccess(a scangov.Approver) bool {
	return a.Role == scangov.RoleOwner || a.Role == scangov.RoleAdmin
}

// withSight returns, for each request, the people of all who see every target
// of it now. After an error the lists hold owners and administrators only.
func (s *Service) withSight(ctx context.Context, tenantID shared.ID, reqs []*scangov.Request, all []scangov.Approver) ([][]scangov.Approver, error) {
	var people []string
	for _, a := range all {
		if !fullAccess(a) {
			people = append(people, a.UserID)
		}
	}
	var (
		sees []map[string]bool
		err  error
	)
	if len(people) > 0 && len(reqs) > 0 {
		if s.scans == nil {
			err = fmt.Errorf("%w: scans not wired", shared.ErrInternal)
		} else {
			defs := make([]scangov.Definition, len(reqs))
			for i, r := range reqs {
				defs[i] = r.Definition
			}
			sees, err = s.scans.PeopleSeeingTargets(ctx, tenantID, defs, people)
		}
	}
	out := make([][]scangov.Approver, len(reqs))
	for i := range reqs {
		for _, a := range all {
			if fullAccess(a) || (err == nil && sees[i][a.UserID]) {
				out[i] = append(out[i], a)
			}
		}
	}
	if err != nil {
		return out, fmt.Errorf("read who sees the scan's targets: %w", err)
	}
	return out, nil
}

// Approvers is who may still approve one request.
type Approvers struct {
	// Eligible are the approvers the rule allows who see every target.
	Eligible []scangov.Approver
	// Self: the viewer may approve their own request.
	Self bool
	// TargetsHidden: the rule allows the viewer, who cannot see every target.
	// They may only reject.
	TargetsHidden bool
}

// ApproversOf answers, for each of a tenant's requests, who may still approve
// it and what viewer may do.
func (s *Service) ApproversOf(ctx context.Context, tenantID shared.ID, reqs []*scangov.Request, viewer string) ([]Approvers, error) {
	if len(reqs) == 0 {
		return nil, nil
	}
	all, err := s.directory(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	able, err := s.withSight(ctx, tenantID, reqs, all)
	if err != nil {
		return nil, err
	}
	out := make([]Approvers, len(reqs))
	for i, r := range reqs {
		out[i].Eligible = r.Eligible(able[i])
		out[i].Self = r.SelfApprovalAllowed(viewer, able[i], s.clock())
		_, allowed := approverOf(r.Eligible(all), viewer)
		_, sees := approverOf(able[i], viewer)
		out[i].TargetsHidden = allowed && !sees
	}
	return out, nil
}

// notifyNoApprover tells the owners that nobody can approve a request, and
// returns how many were told. The requester is not told: they see it on the
// request.
func (s *Service) notifyNoApprover(ctx context.Context, req *scangov.Request, scanName string, all []scangov.Approver) int {
	n := 0
	for _, a := range all {
		if a.Role != scangov.RoleOwner || a.UserID == req.RequestedBy {
			continue
		}
		s.notifyUserMsg(ctx, req.TenantID, a.UserID, "Nobody can approve a scan",
			fmt.Sprintf("%q waits for approval, but no approver of its rule can see all its targets. Change the approval rule, or give an approver access.", scanName),
			"high", req.ScanID, notificationdom.Msg("scan_approval.no_approver", "scan", scanName))
		n++
	}
	return n
}
