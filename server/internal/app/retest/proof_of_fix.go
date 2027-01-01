package retest

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/internal/app/validation"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// FindingValidator dispatches a plain validation re-check
// (*validation.RunService.ValidateFinding).
type FindingValidator interface {
	ValidateFinding(ctx context.Context, tenantID, findingID shared.ID) (shared.ID, error)
}

// ProofOfFix is what runs when a finding is marked fix_applied — by a person
// (POST /findings/actions/fix-applied) or by a Jira "Done". A finding with a
// deterministic re-check (a nuclei template) gets a proof-of-fix retest: its
// own template plus a reachability probe, so "fixed" means the template no
// longer matched on a target that answered, and "still there" sends it back to
// in_progress. Any other finding falls back to a plain validation re-check,
// whose verdict rule never resolves on a reachability probe or a bare miss
// (RFC-039 D3). It replaces the retired whole-asset verification scan (D4).
type ProofOfFix struct {
	retest   *Service
	fallback FindingValidator
	held     HeldStore
}

// NewProofOfFix wires the validator. fallback may be nil. The retest
// scheduler then also queues the checks a limit held back (held.go).
func NewProofOfFix(retest *Service, fallback FindingValidator) *ProofOfFix {
	p := &ProofOfFix{retest: retest, fallback: fallback}
	if retest != nil {
		if held, ok := retest.store.(HeldStore); ok {
			p.held, retest.heldBack = held, p
		}
	}
	return p
}

// ValidateFinding implements finding.AutoValidator. It returns the retest id
// (or the validation command id on the fallback path). A check that a limit or
// a passing fault keeps from starting stays marked and starts later.
func (p *ProofOfFix) ValidateFinding(ctx context.Context, tenantID, findingID shared.ID) (shared.ID, error) {
	ids := []shared.ID{findingID}
	if err := p.Hold(ctx, tenantID, ids); err != nil {
		p.retest.logger.Warn("re-check not marked", "finding_id", findingID.String(), "error", err)
	}
	id, err := p.check(ctx, tenantID, findingID)
	if err == nil || !staysHeld(err) {
		if relErr := p.Release(ctx, tenantID, ids); relErr != nil {
			p.retest.logger.Warn("re-check marker not removed", "finding_id", findingID.String(), "error", relErr)
		}
	}
	return id, err
}

// staysHeld reports whether a later pass can still run a check that failed
// with err.
func staysHeld(err error) bool {
	if errors.Is(err, retestdom.ErrRateLimited) {
		return true
	}
	return !errors.Is(err, shared.ErrValidation) && !errors.Is(err, shared.ErrNotFound) &&
		!errors.Is(err, shared.ErrConflict) && !errors.Is(err, validation.ErrTargetRefused)
}

// ValidateNow is one plain re-check a person asks for on one finding: the
// same cooldown and per-asset limit, refused with the reason, no waiting.
// It returns the queued command.
func (p *ProofOfFix) ValidateNow(ctx context.Context, tenantID, findingID shared.ID) (shared.ID, error) {
	return p.plainCheck(ctx, tenantID, findingID, false)
}

func (p *ProofOfFix) check(ctx context.Context, tenantID, findingID shared.ID) (shared.ID, error) {
	if p.retest != nil {
		rt, err := p.retest.Request(ctx, RequestInput{TenantID: tenantID, FindingID: findingID, Trigger: retestdom.TriggerProofOfFix})
		switch {
		case err == nil:
			return rt.ID, nil
		case errors.Is(err, validation.ErrTargetRefused):
			// Blocked by policy (excluded, out of zone, ownership not
			// confirmed): no other probe of the same target may run.
			return shared.ID{}, err
		case errors.Is(err, retestdom.ErrNotEligible), errors.Is(err, retestdom.ErrNoSensor),
			errors.Is(err, retestdom.ErrNoTemplateSensor):
			// No deterministic re-check for this finding, or no sensor that
			// can run one: fall back to the plain re-check below.
		default:
			return shared.ID{}, err
		}
	}
	return p.plainCheck(ctx, tenantID, findingID, true)
}

// plainCheck queues a plain re-check under the retest limits. orgCap also
// applies the organization's in-flight cap of proof-of-fix checks.
func (p *ProofOfFix) plainCheck(ctx context.Context, tenantID, findingID shared.ID, orgCap bool) (shared.ID, error) {
	if p.fallback == nil {
		return shared.ID{}, retestdom.ErrNotEligible
	}
	if p.retest != nil {
		if err := p.retest.checkPlainLimits(ctx, tenantID, findingID, orgCap); err != nil {
			return shared.ID{}, err
		}
	}
	return p.fallback.ValidateFinding(ctx, tenantID, findingID)
}

// checkPlainLimits applies the limits to a plain re-check. A finding that
// cannot be checked at all is left to the validator, which says why.
func (s *Service) checkPlainLimits(ctx context.Context, tenantID, findingID shared.ID, orgCap bool) error {
	f, err := s.findings.GetByID(ctx, tenantID, findingID)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return nil
		}
		return err
	}
	if f.AssetID().IsZero() {
		return nil
	}
	a, err := s.assets.GetByID(ctx, tenantID, f.AssetID())
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return nil
		}
		return err
	}
	if !validation.NetworkAddressable(a.Type()) {
		return nil
	}
	if orgCap {
		return s.checkLimits(ctx, tenantID, findingID, a.ID(), retestdom.TriggerProofOfFix)
	}
	return s.checkItemLimits(ctx, tenantID, findingID, a.ID())
}
