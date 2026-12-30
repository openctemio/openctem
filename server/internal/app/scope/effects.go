package scope

// Scope effects: what marking something out of scope does beyond scanning
// (research/320, RFC-054 §20). An asset out of scope for good (a permanent
// not_ours or retired exclusion in effect matches it, or the organization
// marked it not its own) has its open findings closed as resolved with the
// closure reason out_of_scope, never counted as fixed. When that stops
// being true (the exclusion is removed, deactivated, shortened to an end
// date or changed to do_not_scan, the decision undone) the findings closed
// that way reopen to the status they had. Remediation tasks, tickets and
// SLA clocks follow the findings through their own reconcilers.
//
// Every kind of out of scope, temporary exclusions and archived assets
// included, also sets the out-of-scope flag on the asset and on its findings
// and exposures (RFC-054 §23), which is what hides them from the default
// views; the flag is cleared when the asset is back in scope.
//
// The reconciler runs as the platform, per organization, after every
// exclusion or "not ours" change (Kick) and on a schedule (ReconcileAll),
// so an expiry, a finding imported meanwhile or a missed kick is caught.
// Each pass is bounded (EffectsBatch per direction) and audited.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/safego"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// EffectsBatch bounds how many findings one pass closes, and how many it
// reopens, per organization. A larger change finishes over the next passes.
const EffectsBatch = 1000

// Flag batches: how many assets and how many rows of each table one
// transaction moves, and how many transactions one pass runs. The first pass
// after an upgrade flags everything that is already out of scope this way.
const (
	FlagAssetBatch  = 1000
	FlagCopyBatch   = 2000
	flagPassBatches = 50
)

// effectsKickTimeout bounds one kicked pass: a full share of flag batches
// takes under two minutes on a busy database.
const effectsKickTimeout = 5 * time.Minute

// EffectsRepository closes and reopens findings (*postgres.ScopeEffectsRepository).
type EffectsRepository interface {
	TenantsWithScopeEffects(ctx context.Context) ([]shared.ID, error)
	CloseOutOfScope(ctx context.Context, tenantID shared.ID, limit int) ([]shared.ID, error)
	ReopenBackInScope(ctx context.Context, tenantID shared.ID, limit int) ([]shared.ID, error)
	SyncAssetFlags(ctx context.Context, tenantID shared.ID, limit int, hide bool) (scopedom.FlagMoves, error)
	SyncFlagCopies(ctx context.Context, tenantID shared.ID, batch, maxBatches int) (moved int, more bool, err error)
	MarkScopeChange(ctx context.Context, tenantID shared.ID) error
	ScopePassStart(ctx context.Context) (time.Time, error)
	FinishScopePass(ctx context.Context, tenantID shared.ID, started time.Time, done, failed bool) error
	ScopeEffectState(ctx context.Context, tenantID shared.ID) (scopedom.EffectState, error)
}

// EffectsResult is what one pass changed in one organization.
type EffectsResult struct {
	Closed   []shared.ID
	Reopened []shared.ID
	Assets   scopedom.FlagMoves // assets that went out of scope or came back
	Copies   int                // findings and exposures that followed them
	More     bool               // the pass ran its share and left flags for the next one
}

// Effects is the scope effects reconciler.
type Effects struct {
	repo   EffectsRepository
	audit  auditapp.EventWriter
	logger *logger.Logger
	hide   bool // the installation's switch (SetHiding)

	mu       sync.Mutex
	inFlight map[shared.ID]bool
	again    map[shared.ID]bool
}

// NewEffects creates the reconciler. audit may be nil (tests).
func NewEffects(repo EffectsRepository, audit auditapp.EventWriter, log *logger.Logger) *Effects {
	return &Effects{repo: repo, audit: audit, hide: true, logger: log.With("service", "scope-effects"),
		inFlight: map[shared.ID]bool{}, again: map[shared.ID]bool{}}
}

// SetHiding is the installation's safety switch (SCOPE_HIDE_OUT_OF_SCOPE).
// Off, the next passes clear every reason that hides, so everything hidden is
// back in every view; closing findings for good is not affected.
func (e *Effects) SetHiding(on bool) { e.hide = on }

// State says whether the organization's last change is still being applied.
func (e *Effects) State(ctx context.Context, tenantID shared.ID) (scopedom.EffectState, error) {
	return e.repo.ScopeEffectState(ctx, tenantID)
}

// SetEffects wires the scope effects reconciler: every saved exclusion
// change kicks a pass for its organization.
func (s *Service) SetEffects(e *Effects) { s.effects = e }

// ReconcileTenant runs one pass for one organization: the out-of-scope
// flags, then close, then reopen. A finding is never both closed and
// reopened: the two predicates are each other's negation. A flag pass that
// fails leaves the flags as they were and does not stop the close and
// reopen, which match the exclusions themselves.
func (e *Effects) ReconcileTenant(ctx context.Context, tenantID shared.ID) (EffectsResult, error) {
	var res EffectsResult
	if tenantID.IsZero() {
		return res, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	started, flagErr := e.repo.ScopePassStart(ctx)
	if flagErr == nil {
		flagErr = e.syncFlags(ctx, tenantID, &res)
		if err := e.repo.FinishScopePass(ctx, tenantID, started, !res.More, flagErr != nil); err != nil {
			e.logger.Warn("scope pass not recorded", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
	}
	closed, err := e.repo.CloseOutOfScope(ctx, tenantID, EffectsBatch)
	if err != nil {
		return res, errors.Join(err, flagErr)
	}
	res.Closed = closed
	reopened, err := e.repo.ReopenBackInScope(ctx, tenantID, EffectsBatch)
	if err != nil {
		e.auditPass(ctx, tenantID, res)
		return res, errors.Join(err, flagErr)
	}
	res.Reopened = reopened
	e.auditPass(ctx, tenantID, res)
	return res, flagErr
}

// syncFlags moves the out-of-scope flags in batches until nothing is left or
// the pass has run its share; the next pass goes on from there. The assets
// go first: the copies follow what the assets say.
func (e *Effects) syncFlags(ctx context.Context, tenantID shared.ID, res *EffectsResult) error {
	assetsLeft, copiesLeft := true, true
	defer func() { res.More = assetsLeft || copiesLeft }()
	for range flagPassBatches {
		m, err := e.repo.SyncAssetFlags(ctx, tenantID, FlagAssetBatch, e.hide)
		if err != nil {
			return err
		}
		res.Assets.Add(m)
		if m.Total() < FlagAssetBatch {
			assetsLeft = false
			break
		}
	}
	n, more, err := e.repo.SyncFlagCopies(ctx, tenantID, FlagCopyBatch, flagPassBatches)
	res.Copies += n
	copiesLeft = more
	return err
}

// ReconcileAll runs one pass for every organization that may have
// something to change, and returns how many findings and assets moved. One
// organization's failure does not stop the others; it is returned at the end,
// so the controller's run counts as failed and operators see it.
func (e *Effects) ReconcileAll(ctx context.Context) (int, error) {
	tenants, err := e.repo.TenantsWithScopeEffects(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	var failed []error
	for _, t := range tenants {
		if ctx.Err() != nil {
			return n, ctx.Err()
		}
		res, err := e.ReconcileTenant(ctx, t)
		n += len(res.Closed) + len(res.Reopened) + res.Assets.Total()
		if err != nil {
			e.logger.Warn("scope effects pass failed", "tenant_id", t.String(), "error", logger.SanitizeError(err))
			failed = append(failed, fmt.Errorf("organization %s: %w", t, err))
		}
	}
	return n, errors.Join(failed...)
}

// Kick runs a pass for the organization soon, in the background, after a
// change that may close or reopen findings. Kicks while a pass runs fold
// into one more pass. Nil-safe.
func (e *Effects) Kick(tenantID shared.ID) {
	if e == nil || tenantID.IsZero() {
		return
	}
	e.markChange(tenantID)
	e.mu.Lock()
	if e.inFlight[tenantID] {
		e.again[tenantID] = true
		e.mu.Unlock()
		return
	}
	e.inFlight[tenantID] = true
	e.mu.Unlock()
	safego.Go(safego.With(e.logger, "tenant_id", tenantID.String()), "scope_effects_kick", func() { e.runKicked(tenantID) })
}

// markChange records the change before Kick returns, so a page read right
// after it already says that the change is being applied.
func (e *Effects) markChange(tenantID shared.ID) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := e.repo.MarkScopeChange(ctx, tenantID); err != nil {
		e.logger.Warn("scope change not marked", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}

func (e *Effects) runKicked(tenantID shared.ID) {
	settled := false
	defer func() {
		// A pass that panicked leaves the tenant free for the next Kick.
		if !settled {
			e.mu.Lock()
			delete(e.inFlight, tenantID)
			delete(e.again, tenantID)
			e.mu.Unlock()
		}
	}()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), effectsKickTimeout)
		res, err := e.ReconcileTenant(ctx, tenantID)
		if err != nil {
			e.logger.Warn("scope effects pass failed", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
		}
		cancel()
		e.mu.Lock()
		// A large change goes on at once instead of waiting for the schedule.
		if !e.again[tenantID] && (err != nil || !res.More) {
			delete(e.inFlight, tenantID)
			e.mu.Unlock()
			settled = true
			return
		}
		delete(e.again, tenantID)
		e.mu.Unlock()
	}
}

// auditPass records what a pass changed (nothing when it changed nothing).
func (e *Effects) auditPass(ctx context.Context, tenantID shared.ID, res EffectsResult) {
	if e.audit == nil || (len(res.Closed) == 0 && len(res.Reopened) == 0) {
		return
	}
	actx := auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: "system"}
	ev := auditapp.NewSuccessEvent(auditdom.ActionScopeEffectsApplied, auditdom.ResourceTypeScopeExclusion, tenantID.String()).
		WithMessage(fmt.Sprintf("%d finding(s) closed as out of scope, %d reopened as back in scope",
			len(res.Closed), len(res.Reopened))).
		WithMetadata("closed", len(res.Closed)).
		WithMetadata("reopened", len(res.Reopened)).
		WithMetadata("closed_ids", idStrings(res.Closed, 50)).
		WithMetadata("reopened_ids", idStrings(res.Reopened, 50))
	auditapp.RecordOrWarn(ctx, e.logger, e.audit, actx, ev)
}

// idStrings is up to max ids as strings (the audit row names a sample; the
// findings' timelines hold every move).
func idStrings(ids []shared.ID, max int) []string {
	n := len(ids)
	if n > max {
		n = max
	}
	out := make([]string, 0, n)
	for _, id := range ids[:n] {
		out = append(out, id.String())
	}
	return out
}
