package scope

// The dry run of the CI trust scope backfill (ci_trust.go).

import (
	"context"
	"fmt"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// PlanCITrust answers what SyncCITrust would do for the trust, without
// writing anything (the backfill's dry run).
func (s *Service) PlanCITrust(ctx context.Context, tenantID shared.ID, in CITrustScope) ([]scopedom.CITrustSyncOutcome, error) {
	if s.ciTrustLinks == nil {
		return nil, ErrCITrustLinksNotWired
	}
	links, err := s.ciTrustLinks.ListByTrust(ctx, tenantID, in.TrustID)
	if err != nil {
		return nil, err
	}
	w := ciTrustWanted(in.Patterns)
	have, drop := w.split(links)
	held := map[string]ciTrustHold{}
	res := make(map[string]scopedom.CITrustSyncOutcome, len(w.patterns))
	g := s.guardrailsFor(tenantID)
	for _, p := range w.order {
		l, linked := have[p]
		if cover, h, ok := w.covering(held, p); ok {
			step, existing, err := s.coveredCITrustStep(ctx, tenantID, p, l, linked, h)
			if err != nil {
				return w.outcomes(res), err
			}
			o := coveredOutcome(p, step, l, existing, cover, h)
			res[p], held[p] = o, coveredHold(o, h)
			continue
		}
		o, err := s.planCITrustPattern(ctx, tenantID, g, p, l, linked)
		if err != nil {
			return w.outcomes(res), err
		}
		res[p], held[p] = o, outcomeHold(o)
	}
	out := w.outcomes(res)
	for _, l := range drop {
		out = append(out, scopedom.CITrustSyncOutcome{Pattern: l.Pattern, Action: scopedom.CITrustRetired, TargetID: l.TargetID})
	}
	return out, nil
}

// planCITrustPattern answers what the sync does with a pattern no other
// pattern of the trust covers.
func (s *Service) planCITrustPattern(ctx context.Context, tenantID shared.ID, g scopedom.Guardrails, p string,
	l scopedom.CITrustLink, linked bool) (scopedom.CITrustSyncOutcome, error) {
	if linked {
		action := scopedom.CITrustKept
		if l.TargetID == nil {
			action = scopedom.CITrustRemoved
		}
		return scopedom.CITrustSyncOutcome{Pattern: p, Action: action, TargetID: l.TargetID}, nil
	}
	existing, err := s.targetRepo.FindByPattern(ctx, tenantID, scopedom.TargetTypeRepository, p)
	if err != nil {
		return scopedom.CITrustSyncOutcome{Pattern: p}, fmt.Errorf("find scope entry: %w", err)
	}
	if existing != nil {
		id := existing.ID
		return scopedom.CITrustSyncOutcome{Pattern: p, Action: scopedom.CITrustLinked, TargetID: &id}, nil
	}
	// A pattern the platform refuses is an outcome, not a failure of the plan.
	refusal := scopedom.ValidatePattern(scopedom.TargetTypeRepository, p)
	if refusal == nil {
		refusal = g.CheckPattern(scopedom.TargetTypeRepository, p)
	}
	if refusal != nil {
		return scopedom.CITrustSyncOutcome{Pattern: p, Action: scopedom.CITrustRefused, Err: refusal}, nil //nolint:nilerr // a refusal is an outcome
	}
	return scopedom.CITrustSyncOutcome{Pattern: p, Action: scopedom.CITrustCreated}, nil
}
