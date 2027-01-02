package retest

// Checks that a fix report asked for and a limit held back. The marker is
// written with the status change (durable_jobs, kind finding_recheck); each
// scheduler pass queues what now fits, oldest first and organization by
// organization in turn.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/validation"
	retestdom "github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// MaxWait is how long a fix report waits for its check before the finding
// says it was not checked.
const MaxWait = 72 * time.Hour

// One pass looks at this many waiting reports, per organization and in all.
const (
	heldPerTenant = 200
	heldPerPass   = 1000
)

// HeldStore keeps the fix reports whose check is not queued yet
// (*postgres.FindingRetestRepository).
type HeldStore interface {
	Hold(ctx context.Context, tenantID shared.ID, ids []shared.ID) error
	Release(ctx context.Context, tenantID shared.ID, ids []shared.ID) error
	CountHeld(ctx context.Context, tenantID shared.ID, ids []shared.ID) (int, error)
	ClaimHeld(ctx context.Context, perTenant, total int) ([]retestdom.Held, error)
	Defer(ctx context.Context, tenantID, findingID shared.ID) error
	RecordNotChecked(ctx context.Context, tenantID, findingID shared.ID, reason string) error
	CountPendingPlain(ctx context.Context, tenantID shared.ID) (int, error)
}

// Hold marks the fix_applied findings of ids as waiting for their check.
func (p *ProofOfFix) Hold(ctx context.Context, tenantID shared.ID, ids []shared.ID) error {
	if p.held == nil {
		return nil
	}
	return p.held.Hold(ctx, tenantID, ids)
}

// Release forgets the wait of ids.
func (p *ProofOfFix) Release(ctx context.Context, tenantID shared.ID, ids []shared.ID) error {
	if p.held == nil {
		return nil
	}
	return p.held.Release(ctx, tenantID, ids)
}

// Waiting counts the findings of ids whose check starts later by itself.
func (p *ProofOfFix) Waiting(ctx context.Context, tenantID shared.ID, ids []shared.ID) (int, error) {
	if p.held == nil {
		return 0, nil
	}
	return p.held.CountHeld(ctx, tenantID, ids)
}

// runHeld queues the waiting checks that fit now. Best effort: what fails
// stays waiting.
func (s *Service) runHeld(ctx context.Context) {
	p := s.heldBack
	if p == nil {
		return
	}
	waiting, err := p.held.ClaimHeld(ctx, heldPerTenant, heldPerPass)
	if err != nil {
		s.logger.Warn("held re-checks: claim failed", "error", err)
		return
	}
	stopped := map[shared.ID]bool{}
	for _, h := range waiting {
		if stopped[h.TenantID] {
			continue
		}
		stop, err := s.serveHeld(ctx, p, h)
		if err != nil {
			s.logger.Warn("held re-check", "tenant_id", h.TenantID.String(), "finding_id", h.FindingID.String(), "error", err)
		}
		stopped[h.TenantID] = stop
	}
}

// serveHeld ends or serves one wait. stop: nothing else of this organization
// can start in this pass.
func (s *Service) serveHeld(ctx context.Context, p *ProofOfFix, h retestdom.Held) (stop bool, err error) {
	release := func() error { return p.held.Release(ctx, h.TenantID, []shared.ID{h.FindingID}) }

	f, err := s.findings.GetByID(ctx, h.TenantID, h.FindingID)
	switch {
	case errors.Is(err, shared.ErrNotFound):
		return false, release()
	case err != nil:
		return false, err
	case f.Status() != vulnerability.FindingStatusFixApplied:
		return false, release()
	}
	last, err := s.store.LastRequestedAt(ctx, h.TenantID, h.FindingID)
	if err != nil {
		return false, err
	}
	if last != nil && last.After(h.ReportedAt) {
		return false, release() // checked meanwhile
	}
	if s.now().Sub(h.ReportedAt) > MaxWait {
		return false, p.held.RecordNotChecked(ctx, h.TenantID, h.FindingID,
			fmt.Sprintf("not checked: no check could start within %d hours of the fix report", int(MaxWait.Hours())))
	}

	_, err = p.check(ctx, h.TenantID, h.FindingID)
	switch {
	case err == nil:
		return false, release()
	case errors.Is(err, errOrganizationBusy):
		return true, nil
	case errors.Is(err, validation.ErrNoValidationSensor), errors.Is(err, retestdom.ErrNoSensor):
		return true, p.held.Defer(ctx, h.TenantID, h.FindingID)
	case errors.Is(err, validation.ErrTargetRefused):
		return false, p.held.RecordNotChecked(ctx, h.TenantID, h.FindingID,
			"not checked: the target is no longer allowed by the scope")
	case !staysHeld(err):
		return false, release()
	case errors.Is(err, retestdom.ErrRateLimited):
		return false, p.held.Defer(ctx, h.TenantID, h.FindingID)
	default:
		return false, errors.Join(err, p.held.Defer(ctx, h.TenantID, h.FindingID))
	}
}
