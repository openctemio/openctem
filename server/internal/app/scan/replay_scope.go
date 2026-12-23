package scan

import (
	"context"
)

// CheckStartInDataScope is the data-scope part of starting the scan's run
// again, for a repeat of a request that already started one (the
// Idempotency-Key replay of "Run now" and quick scan). It runs the check the
// trigger runs: the scan's targets and asset-group members are limited to
// what the caller (the request's user, never the scan's owner) may act on,
// and a scan with nothing left in the caller's scope is refused with the
// answer a trigger gives, so the refusal does not tell that a run exists.
// The scan is read by tenant: another organization's scan is not found.
// A failed lookup refuses (fail closed).
func (s *Service) CheckStartInDataScope(ctx context.Context, tenantID, scanID string) error {
	sc, err := s.GetScan(ctx, tenantID, scanID)
	if err != nil {
		return err
	}
	resolved, err := s.resolveScanTargets(ctx, sc)
	if err != nil {
		return err
	}
	// Only the data scope refuses here: a scan whose targets are all
	// unconfirmed, excluded or the like is not a change in what this
	// caller may see of the run.
	if len(resolved.Targets) == 0 && resolved.OutOfScope > 0 {
		return recordResolvedTargets(sc, resolved, map[string]any{})
	}
	return nil
}
