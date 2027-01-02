package finding

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/telemetry"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/scoring"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// PriorityClassificationService orchestrates finding priority classification.
// It enriches findings with EPSS/KEV data, evaluates override rules,
// and applies the default CTEM classification logic.
type PriorityClassificationService struct {
	findingRepo vulnerability.FindingRepository
	assetRepo   asset.Repository
	epssRepo    EPSSRepository
	kevRepo     KEVRepository
	// ssvcRepo reads the CISA SSVC exploitation values (exploit_feed.go).
	// Optional: nil keeps the stored feed values.
	ssvcRepo      SSVCRepository
	ruleRepo      PriorityRuleRepository
	auditRepo     PriorityAuditRepository
	controlLookup CompensatingControlLookup // optional, may be nil
	// loweringDates says until when a control may still lower a class.
	loweringDates ControlLoweringDates
	// businessContext resolves per-asset business-unit / business-service
	// criticality so an asset's EFFECTIVE criticality can be raised to the most
	// critical of {own, its BU, the services it powers} — CTEM's business
	// alignment. Optional — nil keeps classification on the asset's own
	// criticality (a pure floor, never a downgrade).
	businessContext BusinessContextLookup
	// reachabilityOracle feeds attack-path reachability into classification:
	// an internal asset that sits on a validated internet→KEV/crown-jewel attack
	// path is treated as reachable, so the "KEV+reachable→P0" / "critical+
	// reachable→P1" gates fire for the whole chain, not just directly-public
	// assets. Optional — nil keeps the asset-exposure-only fallback (no change).
	reachabilityOracle ReachabilityOracle
	// threatModelOracle feeds the threat-model engine's output into
	// classification: an asset sitting on an OPEN, high-score threat in the
	// tenant's latest generated threat model (attacker × chain-hop × technique)
	// is treated as reachable, so the exploitability gates fire on the whole
	// modeled chain. Optional — nil keeps classification unchanged (no threat
	// model / no oracle → no effect, never a downgrade).
	threatModelOracle ThreatModelOracle
	// F3 / optional publisher that fires a priority-changed
	// event whenever class transitions. Nil → no publishing (safe
	// default; classification still runs).
	changePublisher PriorityChangePublisher
	// optional flood guard that suppresses downstream fan-out
	// on bursts at the highest priority class. Nil → always fan out
	// (legacy behaviour, unsafe on noisy tenants). Classification
	// itself is NEVER altered by the guard — only the event emission.
	priorityFloodGuard *PriorityFloodGuard
	// assetOwner reports, per asset, whether an owner is assigned (batch,
	// tenant-scoped). It backs the CTEM "ownership unknown defaults to P2
	// minimum" floor: a finding on an unowned asset is never below P2. Optional —
	// nil keeps classification unchanged (no floor). See asset_ownership.go.
	assetOwner AssetOwnerLookup
	// ownershipFloor is the per-tenant toggle for that floor. The floor (and the
	// owner-presence lookup) runs ONLY for tenants that enabled it, so it is
	// opt-in and never a blanket forced change. Nil → off for every tenant.
	ownershipFloor OwnershipFloorPolicy
	logger         *logger.Logger

	// dataScope narrows the dry run to the findings the caller may see. The
	// dry run refuses to run without it (it never reads unscoped).
	dataScope *datascope.Enforcer

	// attribution caps findings on unconfirmed assets at P2 (RFC-036 §6.8).
	attribution AttributionLookup
}

// SetDataScope wires the enforcer that scopes DryRunRule to the caller.
func (s *PriorityClassificationService) SetDataScope(e *datascope.Enforcer) {
	s.dataScope = e
}

// ModelChangeReader reads what the newest priority model changed.
type ModelChangeReader interface {
	LastModelChange(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (*scoring.LastModelChange, error)
}

// LastModelChange returns what the newest priority model changed for the
// organization, naming only assets the caller may see. Nil when nothing did.
func (s *PriorityClassificationService) LastModelChange(ctx context.Context, tenantID shared.ID, r ModelChangeReader) (*scoring.LastModelChange, error) {
	scope, err := s.dataScope.ResolveStrict(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return r.LastModelChange(s.dataScope.WithFindingViewer(ctx), tenantID, scope)
}

// SetControlLookup wires the compensating control lookup for priority calculation.
func (s *PriorityClassificationService) SetControlLookup(lookup CompensatingControlLookup) {
	s.controlLookup = lookup
}

// SetBusinessContextLookup wires the business-unit / business-service criticality
// lookup used to raise an asset's effective criticality. Safe to call after
// construction; nil keeps classification on the asset's own criticality.
func (s *PriorityClassificationService) SetBusinessContextLookup(lookup BusinessContextLookup) {
	s.businessContext = lookup
}

// businessContextFor fetches a single asset's business context (single-finding
// path). A nil lookup, a zero asset, or any error yields the zero context —
// which can only classify upwards via effectiveCriticality, never a downgrade.
func (s *PriorityClassificationService) businessContextFor(ctx context.Context, tenantID, assetID shared.ID) AssetBusinessContext {
	if s.businessContext == nil || assetID.IsZero() {
		return AssetBusinessContext{}
	}
	m, err := s.businessContext.GetForAssets(ctx, tenantID, []shared.ID{assetID})
	if err != nil {
		s.logger.Warn("business context lookup failed",
			"tenant_id", tenantID.String(), "error", err.Error())
		return AssetBusinessContext{}
	}
	return m[assetID]
}

// ReachabilityOracle returns, for a tenant, the set of asset IDs that sit on a
// validated attack path from a public entry point to a KEV/crown-jewel target
// (entry points + hops + targets of the exposure-chain graph). Implemented over
// the attack-surface service with a short TTL cache so per-finding classification
// stays cheap.
type ReachabilityOracle interface {
	// ReachableFromPublic leaves out paths that exist only because of a pentest
	// finding; ReachableForPentest has every path and is for the priority of
	// pentest findings, which only the members of their campaign see.
	ReachableFromPublic(ctx context.Context, tenantID shared.ID) (map[string]bool, error)
	ReachableForPentest(ctx context.Context, tenantID shared.ID) (map[string]bool, error)
}

// ErrReachabilityPaused is what a ReachabilityOracle answers while it does not
// repeat a lookup that took too long. The failure itself was reported before.
var ErrReachabilityPaused = errors.New("attack-path reachability is not looked up for now")

// SetReachabilityOracle wires attack-path reachability into classification.
// Optional — nil keeps the asset-exposure-only fallback.
func (s *PriorityClassificationService) SetReachabilityOracle(o ReachabilityOracle) {
	s.reachabilityOracle = o
}

// reachableSet fetches the tenant's attack-path-reachable asset set; a nil oracle
// or any error yields an empty set (classification degrades to the exposure-only
// fallback — never blocks). source is the source of the finding to classify.
func (s *PriorityClassificationService) reachableSet(ctx context.Context, tenantID shared.ID, source vulnerability.FindingSource) map[string]bool {
	if s.reachabilityOracle == nil {
		return nil
	}
	read := s.reachabilityOracle.ReachableFromPublic
	if source == vulnerability.FindingSourcePentest {
		read = s.reachabilityOracle.ReachableForPentest
	}
	set, err := read(ctx, tenantID)
	if errors.Is(err, ErrReachabilityPaused) {
		return nil
	}
	if err != nil {
		s.logger.Warn("attack-path reachability lookup failed", "tenant_id", tenantID.String(), "error", err.Error())
		return nil
	}
	return set
}

// ThreatModelOracle returns, for a tenant, the set of asset IDs that sit on an
// OPEN, high-score threat in the tenant's latest generated threat model — the
// entry points, hops, and targets of unmitigated modeled attack chains. Mirrors
// ReachabilityOracle: implemented over the threat-model store with a short TTL
// cache so per-finding classification stays cheap (one tenant-scoped, indexed
// query per cache miss — no N+1).
type ThreatModelOracle interface {
	OnOpenThreatPath(ctx context.Context, tenantID shared.ID) (map[string]bool, error)
}

// SetThreatModelOracle wires the threat-model engine's output into
// classification. Optional — nil keeps classification unchanged.
func (s *PriorityClassificationService) SetThreatModelOracle(o ThreatModelOracle) {
	s.threatModelOracle = o
}

// setControlProtection applies a single asset's effective reduction factor to a
// priority context. Only a measured reduction of at least
// vulnerability.MinControlReduction marks the asset as protected; a smaller
// factor (or the column default 0) changes nothing, so a token control cannot
// move a finding. The lookup already counts only active, tested-pass,
// unexpired controls.
//
// This is the one place the "protected" rule is expressed; both the per-finding
// and the batch classification paths go through it.
func setControlProtection(pctx *vulnerability.PriorityContext, reduction float64) {
	if reduction < vulnerability.MinControlReduction {
		return
	}
	pctx.IsProtected = true
	pctx.ControlReductionFactor = reduction
}

// applyControlProtection marks pctx as protected when the finding's asset is
// covered by an effective compensating control.
//
// This is the ONLY thing that makes a compensating control affect priority, so
// every path that builds a PriorityContext must call it. It previously lived
// inline in the batch and explain paths but not in ClassifyFinding — which is
// the path the control-change fan-out itself drives (LinkAssets → reclassify
// sweep → Reclassifier.reclassifyAsset → ClassifyFinding), so linking an asset
// to a control enqueued a sweep through a classifier that could not see
// controls. Keep this shared rather than re-inlining it.
//
// Advisory: a nil lookup, a zero asset, or any error leaves pctx untouched,
// which can only classify upwards — never a silent downgrade.
func (s *PriorityClassificationService) applyControlProtection(
	ctx context.Context,
	tenantID shared.ID,
	assetID shared.ID,
	pctx *vulnerability.PriorityContext,
) {
	if s.controlLookup == nil || assetID.IsZero() {
		return
	}
	reductions, err := s.controlLookup.GetEffectiveForAssets(ctx, tenantID, []shared.ID{assetID})
	if err != nil {
		s.logger.Warn("compensating control lookup failed",
			"tenant_id", tenantID.String(), "error", err.Error())
		return
	}
	setControlProtection(pctx, reductions[assetID])
}

// threatenedSet fetches the tenant's open-threat-path asset set; a nil oracle or
// any error yields a nil set (classification is unaffected — the signal simply
// does not fire, never a downgrade).
func (s *PriorityClassificationService) threatenedSet(ctx context.Context, tenantID shared.ID) map[string]bool {
	if s.threatModelOracle == nil {
		return nil
	}
	set, err := s.threatModelOracle.OnOpenThreatPath(ctx, tenantID)
	if err != nil {
		s.logger.Warn("threat-model lookup failed", "tenant_id", tenantID.String(), "error", err.Error())
		return nil
	}
	return set
}

// SetChangePublisher wires the priority-change event publisher. Safe to
// call after construction; nil disables publishing.
func (s *PriorityClassificationService) SetChangePublisher(p PriorityChangePublisher) {
	s.changePublisher = p
}

// SetPriorityFloodGuard wires the anti-flap budget used to suppress
// downstream fan-out on top-class bursts from noisy scanners. Nil
// disables the guard. Safe to call after construction.
func (s *PriorityClassificationService) SetPriorityFloodGuard(g *PriorityFloodGuard) {
	s.priorityFloodGuard = g
}

// EPSSRepository provides EPSS score lookups.
type EPSSRepository interface {
	GetByCVEIDs(ctx context.Context, cveIDs []string) (map[string]EPSSData, error)
}

// KEVRepository provides KEV catalog lookups.
type KEVRepository interface {
	GetByCVEIDs(ctx context.Context, cveIDs []string) (map[string]KEVData, error)
}

// PriorityRuleRepository provides override rule lookups.
type PriorityRuleRepository interface {
	ListActiveByTenant(ctx context.Context, tenantID shared.ID) ([]*vulnerability.PriorityOverrideRule, error)
}

// PriorityAuditRepository records priority changes.
type PriorityAuditRepository interface {
	LogChange(ctx context.Context, entry PriorityAuditEntry) error
}

// PriorityAuditBatchRepository is optionally implemented by a
// PriorityAuditRepository that can write many entries in one statement. The
// batch classification path uses it so an import of N findings costs one
// round trip per chunk instead of N.
type PriorityAuditBatchRepository interface {
	LogChanges(ctx context.Context, entries []PriorityAuditEntry) error
}

// priorityAuditChunk bounds one batched audit insert.
const priorityAuditChunk = 1000

// PriorityChangeEvent is emitted whenever a finding's priority class
// transitions to a new value. Downstream consumers (notification
// service, assignment-rule service, dashboard live feed) subscribe via
// the outbox.
//
// (F3, B1, B2): emission is the mechanism that wires the
// reclassification sweep to the rest of the system. Without this
// event, a priority change is a silent dashboard update — an operator
// can miss that a P3 just became P0.
type PriorityChangeEvent struct {
	TenantID      shared.ID
	FindingID     shared.ID
	PreviousClass *vulnerability.PriorityClass // nil for first classification
	NewClass      vulnerability.PriorityClass
	Reason        string
	Source        string // "auto" | "rule" | "sweep" | "manual"
	RuleID        *shared.ID
	At            time.Time
	// Burst marks an escalation past the flood budget: it is told as part
	// of a summary, never on its own.
	Burst bool
}

// PriorityChangePublisher delivers priority-change events to downstream
// consumers, typically by inserting into the notification outbox.
// Optional — when nil, classification still runs but no event is fired.
type PriorityChangePublisher interface {
	Publish(ctx context.Context, event PriorityChangeEvent) error
}

// CompensatingControlLookup provides lookups for effective controls on assets/findings.
type CompensatingControlLookup interface {
	// GetEffectiveForAssets returns max reduction_factor per asset with active+effective controls.
	// Returns map[assetID]reductionFactor (0.0-1.0).
	GetEffectiveForAssets(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) (map[shared.ID]float64, error)
}

// EPSSData holds EPSS score for a CVE.
type EPSSData struct {
	Score      float64  // probability, 0-1
	Percentile *float64 // rank, canonical 0-100 (epss_scores.percentile); nil when unknown
}

// KEVData holds KEV catalog info for a CVE.
type KEVData struct {
	DueDate    *time.Time
	Ransomware string
}

// PriorityAuditEntry represents a priority change log entry.
type PriorityAuditEntry struct {
	TenantID      shared.ID
	FindingID     shared.ID
	PreviousClass *vulnerability.PriorityClass
	NewClass      vulnerability.PriorityClass
	Reason        string
	Source        string // "auto", "rule", "manual"
	RuleID        *shared.ID
	ActorID       *shared.ID
}

// NewPriorityClassificationService creates a new service.
func NewPriorityClassificationService(
	findingRepo vulnerability.FindingRepository,
	assetRepo asset.Repository,
	epssRepo EPSSRepository,
	kevRepo KEVRepository,
	ruleRepo PriorityRuleRepository,
	auditRepo PriorityAuditRepository,
	log *logger.Logger,
) *PriorityClassificationService {
	return &PriorityClassificationService{
		findingRepo: findingRepo,
		assetRepo:   assetRepo,
		epssRepo:    epssRepo,
		kevRepo:     kevRepo,
		ruleRepo:    ruleRepo,
		auditRepo:   auditRepo,
		logger:      log.With("service", "priority-classification"),
	}
}

// ClassifyFinding computes priority for a single finding.
//
// (O1 invariant): emits ctem_stage_* metrics so dashboards and
// alert rules have real numbers for the Prioritization stage. Skipped
// on manual overrides — those bypass the stage entirely.
func (s *PriorityClassificationService) ClassifyFinding(
	ctx context.Context,
	tenantID shared.ID,
	finding *vulnerability.Finding,
	assetEntity *asset.Asset,
) error {
	// Skip manual overrides
	if finding.PriorityClassOverride() {
		return nil
	}

	// O1: mark entry into the Prioritization stage. Priority label
	// uses the class BEFORE classification so the counter reflects
	// "what came in", not "what we just decided".
	stageStart := time.Now()
	prevLabel := ""
	if pc := finding.PriorityClass(); pc != nil {
		prevLabel = string(*pc)
	}
	telemetry.ObserveStageIn(telemetry.StagePrioritization, tenantID.String(), prevLabel)
	defer func() {
		telemetry.ObserveStageLatency(telemetry.StagePrioritization, tenantID.String(), time.Since(stageStart))
	}()

	// Business-aligned criticality: raise the asset to the MAX of {own, its
	// business unit, the services it powers}. Single-finding path → one direct
	// lookup (the batch path preloads a map instead). critReason is appended to
	// the classification reason below so a business-driven bump is auditable.
	var effCrit asset.Criticality
	var critReason string
	if assetEntity != nil {
		effCrit, critReason = asset.EffectiveCriticality(assetEntity.Criticality(),
			s.businessContextFor(ctx, tenantID, assetEntity.ID()))
	}

	// Build priority context (with attack-path reachability + threat-model
	// signal, if wired). Both oracle lookups are tenant-scoped and cached.
	reachable := s.reachableSet(ctx, tenantID, finding.Source())
	// Owner presence feeds the CTEM ownership floor, but only when the tenant
	// opted in — otherwise we skip the lookup entirely (no floor, no query).
	var hasOwner map[shared.ID]bool
	if s.ownershipFloorEnabled(ctx, tenantID) {
		hasOwner = s.ownerPresence(ctx, tenantID, assetIDsOf(assetEntity))
	}
	pctx := s.buildPriorityContext(finding, assetEntity, effCrit, reachable, s.threatenedSet(ctx, tenantID), hasOwner)
	if assetEntity != nil {
		pctx.AttributionUnconfirmed = s.unconfirmedAssets(ctx, tenantID, []shared.ID{assetEntity.ID()})[assetEntity.ID()]
	}

	// A compensating control on the finding's asset; it lowers the class only
	// during the organization's notice period.
	s.applyControlProtection(ctx, tenantID, finding.AssetID(), &pctx)
	allowControlLowering(&pctx, finding, pctx.IsProtected && s.controlsMayLower(ctx, tenantID))

	// Part 2: persist the derived attacker-reachability onto the finding so the
	// is_reachable column stops lying (always-false). Fail-safe inside.
	persistReachability(finding, pctx, reachable, assetEntity)

	// Evaluate tenant override rules first
	rules, err := s.ruleRepo.ListActiveByTenant(ctx, tenantID)
	if err != nil {
		s.logger.Warn("failed to load override rules, using defaults", "error", err)
		rules = nil
	}

	var classification vulnerability.PriorityClassification
	matched := false

	for _, rule := range rules {
		if rule.Matches(pctx) {
			classification = ruleClassification(rule, pctx, true)
			matched = true
			break
		}
	}

	if !matched {
		classification = vulnerability.ClassifyPriority(pctx)
	}

	// Explainability: record that a business unit / service raised the asset's
	// effective criticality, so the classification reason is auditable.
	classification.Reason = explainReason(classification, pctx, critReason)
	// The caps of a version match come before the class is stored, audited
	// or announced.
	classification = vulnerability.CapVersionMatch(finding, classification)

	// Apply classification
	previousClass := finding.PriorityClass()
	finding.SetPriorityClassification(classification.Class, classification.Reason)

	// Log audit entry, only when the class moved: the reclassification sweep
	// re-confirms the same class for nearly every finding, and an entry per
	// re-confirmation buried the transitions (as the batch path already does).
	if previousClass == nil || *previousClass != classification.Class {
		entry := PriorityAuditEntry{
			TenantID:      tenantID,
			FindingID:     finding.ID(),
			PreviousClass: previousClass,
			NewClass:      classification.Class,
			Reason:        classification.Reason,
			Source:        classification.Source,
			RuleID:        classification.RuleID,
		}
		if err := s.auditRepo.LogChange(ctx, entry); err != nil {
			s.logger.Warn("failed to log priority audit", "finding_id", finding.ID(), "error", err)
		}
	}

	// O1: mark exit from Prioritization. Transition vs no-transition
	// maps to advanced vs deferred — re-confirming the same class is
	// still "work done" but doesn't feed the downstream stages.
	outcome := telemetry.OutcomeAdvanced
	if previousClass != nil && *previousClass == classification.Class {
		outcome = telemetry.OutcomeDeferred
	}
	telemetry.ObserveStageOut(telemetry.StagePrioritization, tenantID.String(), outcome)

	// F3 / emit priority_changed event on actual transition.
	// First classification (previousClass == nil) also emits so
	// downstream services can react to "first P0 detected".
	s.publishIfChanged(ctx, tenantID, finding.ID(), previousClass, classification)

	return nil
}

// publishIfChanged fires a PriorityChangeEvent when the class actually
// transitioned (or on first classification). Safe when the publisher is
// nil. Errors are logged, not propagated — a publish failure must not
// roll back a successful classification.
// auditClassChange writes a priority_class_audit_log entry when the class
// actually moved. Independent of the change publisher and the flood guard: the
// audit trail must record the classification even when notification fan-out is
// suppressed. No-op when no audit repo is wired.
func (s *PriorityClassificationService) auditClassChange(
	ctx context.Context,
	tenantID shared.ID,
	f *vulnerability.Finding,
	previousClass *vulnerability.PriorityClass,
	c vulnerability.PriorityClassification,
) {
	entry, ok := s.classChangeEntry(tenantID, f, previousClass, c)
	if !ok {
		return
	}
	if err := s.auditRepo.LogChange(ctx, entry); err != nil {
		s.logger.Warn("failed to log priority audit", "finding_id", f.ID(), "error", err)
	}
}

// classChangeEntry builds the audit entry for a class transition. ok is false
// when nothing is to be recorded: no audit repo, or the class did not move (a
// re-confirming sweep must not flood the log).
func (s *PriorityClassificationService) classChangeEntry(
	tenantID shared.ID,
	f *vulnerability.Finding,
	previousClass *vulnerability.PriorityClass,
	c vulnerability.PriorityClassification,
) (PriorityAuditEntry, bool) {
	if s.auditRepo == nil {
		return PriorityAuditEntry{}, false
	}
	if previousClass != nil && *previousClass == c.Class {
		return PriorityAuditEntry{}, false
	}
	return PriorityAuditEntry{
		TenantID:      tenantID,
		FindingID:     f.ID(),
		PreviousClass: previousClass,
		NewClass:      c.Class,
		Reason:        c.Reason,
		Source:        c.Source,
		RuleID:        c.RuleID,
	}, true
}

// logClassChanges writes the batch path's audit entries: in chunks through
// LogChanges when the repository supports it, one by one otherwise. A failed
// write is logged and does not undo the classification.
func (s *PriorityClassificationService) logClassChanges(ctx context.Context, entries []PriorityAuditEntry) {
	if len(entries) == 0 || s.auditRepo == nil {
		return
	}
	if batch, ok := s.auditRepo.(PriorityAuditBatchRepository); ok {
		for start := 0; start < len(entries); start += priorityAuditChunk {
			end := min(start+priorityAuditChunk, len(entries))
			if err := batch.LogChanges(ctx, entries[start:end]); err != nil {
				s.logger.Warn("failed to log priority audit (batch)", "entries", end-start, "error", err)
			}
		}
		return
	}
	for _, e := range entries {
		if err := s.auditRepo.LogChange(ctx, e); err != nil {
			s.logger.Warn("failed to log priority audit (batch)", "finding_id", e.FindingID, "error", err)
		}
	}
}

func (s *PriorityClassificationService) publishIfChanged(
	ctx context.Context,
	tenantID, findingID shared.ID,
	previousClass *vulnerability.PriorityClass,
	c vulnerability.PriorityClassification,
) {
	if s.changePublisher == nil {
		return
	}
	if previousClass != nil && *previousClass == c.Class {
		return // no transition
	}
	if model, ok := scoring.ModelChangeFrom(ctx); ok && !model.Closed {
		// A new platform model can move many findings to P0 at once: its one
		// summary, critical then, stands for all of them.
		return
	}
	if scoring.ControlRuleFrom(ctx) {
		// Controls stopped lowering: one summary for the organization, no
		// event per finding, not even for a move into P0.
		return
	}
	if changeEventsCoalesced(ctx) && c.Class != vulnerability.PriorityP0 {
		// A recompute caused by a scoring change: the worker sends one
		// summary for the whole change instead of one event per finding.
		// A move INTO P0 still gets its own event (the flood guard below
		// bounds it). Every other move is in the summary.
		return
	}

	// Anti-flood: past the organization's rolling budget at the protected
	// class the event is still published, marked so that it is told in a
	// summary instead of on its own. Classes below the protected one are
	// never throttled.
	burst := false
	if s.priorityFloodGuard != nil {
		shouldFanOut, err := s.priorityFloodGuard.ShouldFanOut(ctx, tenantID, c.Class)
		switch {
		case errors.Is(err, ErrPriorityFloodSuppressed):
			burst = true
			s.logger.Debug("priority_changed over the flood budget; summarized",
				"tenant_id", tenantID.String(),
				"finding_id", findingID.String(),
				"class", string(c.Class),
			)
		case err != nil:
			// Any other error (ctx cancelled) → don't publish, but let
			// caller see via log. Classification is already recorded.
			s.logger.Warn("priority flood guard error; skipping publish",
				"finding_id", findingID, "error", err)
			return
		case !shouldFanOut:
			return
		}
	}

	ev := PriorityChangeEvent{
		TenantID:      tenantID,
		FindingID:     findingID,
		PreviousClass: previousClass,
		NewClass:      c.Class,
		Reason:        c.Reason,
		Source:        c.Source,
		RuleID:        c.RuleID,
		At:            time.Now().UTC(),
		Burst:         burst,
	}
	if err := s.changePublisher.Publish(ctx, ev); err != nil {
		s.logger.Warn("publish priority_changed failed", "finding_id", findingID, "error", err)
		// Refund the slot so a transient publish failure doesn't
		// permanently burn budget. On retry the caller should re-run
		// classification → ShouldFanOut → Publish.
		if s.priorityFloodGuard != nil && !burst && c.Class == vulnerability.PriorityP0 {
			s.priorityFloodGuard.Refund(tenantID)
		}
	}
}

// EnrichAndClassifyBatch enriches findings with EPSS/KEV and classifies priority.
// Used after ingest to process a batch of new/updated findings.
func (s *PriorityClassificationService) EnrichAndClassifyBatch(
	ctx context.Context,
	tenantID shared.ID,
	findings []*vulnerability.Finding,
	assets map[shared.ID]*asset.Asset,
) error {
	announce, err := s.EnrichAndClassifyQuietly(ctx, tenantID, findings, assets)
	if announce != nil {
		announce(ctx, func(*vulnerability.Finding) bool { return true })
	}
	if errors.Is(err, vulnerability.ErrPriorityIncomplete) {
		return nil // classified; the next sweep fills in the rest
	}
	return err
}

// EnrichAndClassifyQuietly is EnrichAndClassifyBatch without its change
// events: announce sends them for the findings the caller keeps, once it
// knows which of them are open (at import an approved exception may close
// some first). ErrPriorityIncomplete comes with the findings classified and
// announce set.
func (s *PriorityClassificationService) EnrichAndClassifyQuietly(
	ctx context.Context,
	tenantID shared.ID,
	findings []*vulnerability.Finding,
	assets map[shared.ID]*asset.Asset,
) (announce func(context.Context, func(*vulnerability.Finding) bool), err error) {
	if len(findings) == 0 {
		return func(context.Context, func(*vulnerability.Finding) bool) {}, nil
	}

	// Shared, batch, read-only enrichment (EPSS/KEV + compensating controls +
	// business context + attack-path reachability + open-threat-path) → one
	// PriorityContext per classifiable finding, no per-finding N+1.
	contexts, complete := s.enrichAndContextualize(ctx, tenantID, findings, assets)

	// Load override rules once.
	rules, err := s.ruleRepo.ListActiveByTenant(ctx, tenantID)
	if err != nil {
		s.logger.Warn("failed to load override rules", "error", err)
		complete = false
	}

	auditEntries := make([]PriorityAuditEntry, 0, len(contexts))
	changes := make([]classChange, 0, len(contexts))
	for _, fc := range contexts {
		f := fc.finding
		classification := classifyContext(rules, fc.pctx)
		// Explainability: record a BU / service criticality bump on the reason.
		classification.Reason = explainReason(classification, fc.pctx, fc.critReason)
		classification = vulnerability.CapVersionMatch(f, classification)

		previousClass := f.PriorityClass()
		f.SetPriorityClassification(classification.Class, classification.Reason)
		// Record the priority change in the audit trail. The batch path is the
		// MAIN classification path (ingest + the finding-priority worker), yet it
		// logged nothing — priority_class_audit_log was empty despite classified
		// findings, so "why/when did this become P0" had no answer. Gated on an
		// actual class change so a re-confirming sweep does not flood the log,
		// and kept independent of publishIfChanged because the flood guard may
		// suppress the fan-out event while the classification still stands.
		if entry, ok := s.classChangeEntry(tenantID, f, previousClass, classification); ok {
			auditEntries = append(auditEntries, entry)
		}
		changes = append(changes, classChange{finding: f, previous: previousClass, now: classification,
			baseline: fc.feedBaseline && previousClass != nil})
	}

	s.logClassChanges(ctx, auditEntries)

	s.logger.Info("batch enrichment and classification complete",
		"findings", len(findings),
	)

	if !complete {
		return s.announcer(tenantID, changes), vulnerability.ErrPriorityIncomplete
	}
	return s.announcer(tenantID, changes), nil
}

// classChange is one classification of a batch, for its change event.
type classChange struct {
	finding  *vulnerability.Finding
	previous *vulnerability.PriorityClass
	now      vulnerability.PriorityClassification
	// baseline: a baseline fill of the feed value (the stream's first
	// import) changes the class like a scoring change: no event per finding,
	// except a move into P0 (publishIfChanged).
	baseline bool
}

// announcer sends the change events of a batch, so the reclassification sweep
// reuses the same path and downstream consumers see every transition.
func (s *PriorityClassificationService) announcer(tenantID shared.ID, changes []classChange) func(context.Context, func(*vulnerability.Finding) bool) {
	return func(ctx context.Context, keep func(*vulnerability.Finding) bool) {
		quietCtx := WithCoalescedChangeEvents(ctx)
		for _, c := range changes {
			if !keep(c.finding) {
				continue
			}
			pubCtx := ctx
			if c.baseline {
				pubCtx = quietCtx
			}
			s.publishIfChanged(pubCtx, tenantID, c.finding.ID(), c.previous, c.now)
		}
	}
}

// findingContext pairs a finding with its fully-built PriorityContext and the
// business-criticality explanation string. Produced by enrichAndContextualize and
// consumed by both EnrichAndClassifyBatch (classify + persist) and DryRunRule
// (read-only rule evaluation) so both share exactly one enrichment path.
type findingContext struct {
	finding    *vulnerability.Finding
	pctx       vulnerability.PriorityContext
	critReason string
	// feedBaseline: the finding got its first feed exploitation value, one
	// the stream's first import already had (applyExploitFeed).
	feedBaseline bool
}

// enrichAndContextualize is the shared, batch, read-only enrichment behind both
// the classify-batch path and the rule dry-run. It batch-loads EPSS/KEV,
// compensating controls, business context, attack-path reachability and the
// open-threat-path set — each ONE tenant-scoped (cached) query, never per-finding
// — mutates every finding IN MEMORY with its EPSS/KEV enrichment, and returns
// each classifiable finding paired with its PriorityContext. It does NOT run
// rules, classify, persist, or emit events; the caller owns that. Findings with
// no loaded asset, or with a manual priority override (which bypasses rule/auto
// classification entirely), are enriched but omitted from the returned set —
// exactly the set of findings a rule can affect. complete is false when a
// lookup that can raise a class failed (EPSS, KEV, the exploitation feed, the
// business context).
func (s *PriorityClassificationService) enrichAndContextualize(
	ctx context.Context,
	tenantID shared.ID,
	findings []*vulnerability.Finding,
	assets map[shared.ID]*asset.Asset,
) (contexts []findingContext, complete bool) {
	complete = true
	// Collect CVE IDs for batch enrichment.
	cveIDs := make([]string, 0)
	for _, f := range findings {
		if f.CVEID() != "" {
			cveIDs = append(cveIDs, f.CVEID())
		}
	}

	// Batch lookup EPSS + KEV.
	var epssMap map[string]EPSSData
	var kevMap map[string]KEVData
	// kevKnown is false only when the KEV lookup failed: the stored flag is
	// then kept (fail-sticky) instead of being cleared on a transient error.
	kevKnown := true
	if len(cveIDs) > 0 {
		var err error
		epssMap, err = s.epssRepo.GetByCVEIDs(ctx, cveIDs)
		if err != nil {
			s.logger.Warn("failed to batch lookup EPSS", "error", err)
			epssMap = make(map[string]EPSSData)
			complete = false
		}
		kevMap, err = s.kevRepo.GetByCVEIDs(ctx, cveIDs)
		if err != nil {
			s.logger.Warn("failed to batch lookup KEV", "error", err)
			kevMap = make(map[string]KEVData)
			kevKnown, complete = false, false
		}
	}
	ssvcMap, ssvcKnown := s.lookupSSVC(ctx, cveIDs)
	if s.ssvcRepo != nil && !ssvcKnown {
		complete = false
	}

	// Batch lookup compensating controls for all asset IDs.
	controlReduction := make(map[shared.ID]float64)
	if s.controlLookup != nil && len(assets) > 0 {
		assetIDList := make([]shared.ID, 0, len(assets))
		for aid := range assets {
			assetIDList = append(assetIDList, aid)
		}
		if m, err := s.controlLookup.GetEffectiveForAssets(ctx, tenantID, assetIDList); err == nil {
			controlReduction = m
		} else {
			s.logger.Warn("failed to batch lookup compensating controls", "error", err)
		}
	}

	// Preload per-asset business context (BU + business-service criticality) for
	// the whole batch — one tenant-scoped query, mirroring the compensating-
	// control preload above, so effective-criticality never costs a per-finding
	// query. A nil lookup or an error leaves the map empty (assets keep their own
	// criticality; never a downgrade).
	businessCtx := make(map[shared.ID]AssetBusinessContext)
	if s.businessContext != nil && len(assets) > 0 {
		assetIDList := make([]shared.ID, 0, len(assets))
		for aid := range assets {
			assetIDList = append(assetIDList, aid)
		}
		if m, err := s.businessContext.GetForAssets(ctx, tenantID, assetIDList); err == nil {
			businessCtx = m
		} else {
			s.logger.Warn("failed to batch lookup business context", "error", err)
			complete = false
		}
	}

	// Attack-path reachability set + open-threat-path set, each computed once for
	// the whole batch (one cached, tenant-scoped query apiece — no per-finding
	// N+1).
	reachableBySource := map[bool]map[string]bool{}
	for _, f := range findings {
		pentest := f.Source() == vulnerability.FindingSourcePentest
		if _, ok := reachableBySource[pentest]; !ok {
			reachableBySource[pentest] = s.reachableSet(ctx, tenantID, f.Source())
		}
	}
	threatened := s.threatenedSet(ctx, tenantID)

	// Owner presence for the whole batch — ONE tenant-scoped query over every
	// asset id (mirrors the compensating-control / business-context preloads
	// above), so the CTEM ownership floor never costs a per-finding query. Only
	// run when the tenant opted into the floor; otherwise leave hasOwner nil so
	// classification is unchanged (no floor, no query). A nil lookup or an error
	// also yields nil -> no floor (fail-safe).
	var hasOwner map[shared.ID]bool
	if s.ownershipFloorEnabled(ctx, tenantID) {
		ownerAssetIDs := make([]shared.ID, 0, len(assets))
		for aid := range assets {
			ownerAssetIDs = append(ownerAssetIDs, aid)
		}
		hasOwner = s.ownerPresence(ctx, tenantID, ownerAssetIDs)
	}

	// Attribution of every asset in the batch: one tenant-scoped query.
	attrAssetIDs := make([]shared.ID, 0, len(assets))
	for aid := range assets {
		attrAssetIDs = append(attrAssetIDs, aid)
	}
	unconfirmed := s.unconfirmedAssets(ctx, tenantID, attrAssetIDs)

	// Read once for the batch, and only when a control covers one of them.
	mayLower := len(controlReduction) > 0 && s.controlsMayLower(ctx, tenantID)

	contexts = make([]findingContext, 0, len(findings))
	for _, f := range findings {
		// Enrich with EPSS.
		if epss, ok := epssMap[f.CVEID()]; ok {
			f.SetEPSSScore(epss.Score)
			// An unknown rank stays unknown, never 0 ("0th percentile").
			f.SetEPSSPercentilePtr(epss.Percentile)
		}
		// Enrich with KEV.
		// The flag follows the catalog both ways: a CVE that left KEV, or a
		// finding whose CVE changed, loses it. Otherwise the finding keeps its
		// KEV floor and deadline cap forever and the intel queue (which compares
		// the flag with the catalog) requeues its asset on every refresh.
		if kev, ok := kevMap[f.CVEID()]; ok {
			f.SetIsInKEV(true)
			if kev.DueDate != nil {
				f.SetKEVDueDate(*kev.DueDate)
			}
		} else if kevKnown && f.IsInKEV() {
			f.ClearKEV()
		}
		// Feed exploitation (CISA SSVC), stored apart from the scanner's own
		// exploit verdict; it follows the feed both ways, like KEV.
		feedBaseline := applyExploitFeed(f, ssvcMap, ssvcKnown)

		a := assets[f.AssetID()]
		if a == nil {
			continue
		}
		// Manual overrides bypass rule/auto classification entirely — enrich but
		// hand back no context, so neither the batch classifier nor a dry-run
		// treats them as (re)classifiable.
		if f.PriorityClassOverride() {
			continue
		}

		// Business-aligned effective criticality from the preloaded batch map.
		effCrit, critReason := asset.EffectiveCriticality(a.Criticality(), businessCtx[f.AssetID()])

		reachable := reachableBySource[f.Source() == vulnerability.FindingSourcePentest]
		pctx := s.buildPriorityContext(f, a, effCrit, reachable, threatened, hasOwner)
		pctx.AttributionUnconfirmed = unconfirmed[f.AssetID()]
		// Same rule as applyControlProtection, fed from the batch map above so
		// the sweep stays one query for the whole batch instead of per finding.
		setControlProtection(&pctx, controlReduction[f.AssetID()])
		allowControlLowering(&pctx, f, mayLower)
		// Part 2: persist derived reachability so is_reachable reflects reality.
		persistReachability(f, pctx, reachable, a)

		contexts = append(contexts, findingContext{finding: f, pctx: pctx, critReason: critReason, feedBaseline: feedBaseline})
	}
	return contexts, complete
}

// classifyContext applies the tenant's active override rules (first match wins,
// by evaluation order as loaded) and falls back to the default CTEM engine when
// none match. Shared by the batch classifier; RuleID is intentionally left unset
// to preserve the batch path's historical audit shape.
func classifyContext(rules []*vulnerability.PriorityOverrideRule, pctx vulnerability.PriorityContext) vulnerability.PriorityClassification {
	for _, rule := range rules {
		if rule.Matches(pctx) {
			return ruleClassification(rule, pctx, false)
		}
	}
	return vulnerability.ClassifyPriority(pctx)
}

// buildPriorityContext constructs PriorityContext from finding + asset.
// effCrit is the asset's EFFECTIVE (business-aligned) criticality — the MAX of
// its own and any business-unit / business-service criticality; "" falls back to
// the asset's own criticality. reachable is the tenant's attack-path-reachable
// asset set (may be nil). threatened is the tenant's open-threat-path asset set
// (may be nil). hasOwner reports which assets have an assigned owner; a NON-NIL
// map means owner presence was looked up (so the ownership floor may apply),
// while a nil map means owner data was unavailable (floor never applies —
// fail-safe).
func (s *PriorityClassificationService) buildPriorityContext(
	f *vulnerability.Finding,
	a *asset.Asset,
	effCrit asset.Criticality,
	reachable map[string]bool,
	threatened map[string]bool,
	hasOwner map[shared.ID]bool,
) vulnerability.PriorityContext {
	ctx := vulnerability.PriorityContext{
		Compliance:           f.FindingType() == vulnerability.FindingTypeCompliance,
		Severity:             f.Severity(),
		CVEID:                f.CVEID(),
		EPSSScore:            f.EPSSScore(),
		EPSSPercentile:       f.EPSSPercentile(),
		IsInKEV:              f.IsInKEV(),
		ValidatedExploitable: f.ValidationOutcome() == vulnerability.ValidationOutcomeReproducible,
		// The feed's exploitation value (CISA SSVC). The scanner's own exploit
		// verdict is kept and shown beside it but is not a priority input.
		FeedExploitation:       f.ExploitFeed().Exploitation,
		FeedExploitationSource: f.ExploitFeed().Source,
		IsReachable:            f.IsReachable(),
		ReachableFromCount:     f.ReachableFromCount(),
		IsInternetAccessible:   f.IsInternetAccessible(),
		IsNetworkAccessible:    f.IsNetworkAccessible(),
		// Business impact (from CTIS finding data) — raises findings the
		// exploitability gates would bury (close-the-loop).
		HighDataExposure: f.DataExposureRisk() == vulnerability.DataExposureRiskHigh ||
			f.DataExposureRisk() == vulnerability.DataExposureRiskCritical,
		HasComplianceImpact: len(f.ComplianceImpact()) > 0,
	}
	// The stored reachability is this classifier's own last answer (persistReachability is its only writer),
	// not evidence. It stands in only while the asset or its attack paths cannot be read; otherwise the answer
	// is worked out anew, so it follows an asset that turned private and the inputs a preview proposes.
	derived := a != nil && reachable != nil
	if derived {
		ctx.IsReachable, ctx.ReachableFromCount = false, 0
	}

	if a != nil {
		// Effective (business-aligned) criticality: the MAX of the asset's own
		// criticality and its business-unit / business-service criticality. It is
		// a floor — it only ever raises the asset above its own value — so every
		// downstream gate (critical+reachable→P1, implicit crown jewel, …) fires
		// on the business-aligned level. "" means the caller supplied no override,
		// so fall back to the asset's own criticality.
		crit := effCrit
		if crit == "" {
			crit = a.Criticality()
		}
		ctx.AssetCriticality = string(crit)
		ctx.AssetExposure = string(a.Exposure())

		// CIA business-impact rating (Scoping critical-asset register) → impact
		// signal. Only-raise: unset ratings (every existing asset) yield a zero
		// score and no bump, so classification is byte-identical to before.
		ctx.CIAImpactScore, ctx.CIAImpactHigh, ctx.CIAImpactDetail = ciaImpact(a)
		// Crown jewel: the assets.is_crown_jewel column.
		if a.IsCrownJewel() {
			ctx.AssetIsCrownJewel = true
		}
		// High criticality assets treated as implicit crown jewels — evaluated on
		// the EFFECTIVE criticality so an asset promoted to critical by its BU /
		// business service is treated as a crown jewel too.
		if crit == asset.CriticalityCritical {
			ctx.AssetIsCrownJewel = true
		}

		// Derive reachability from the asset's exposure level. The finding's own
		// reachability flags are not currently populated by any scanner/ingest
		// path, so without this the "KEV + reachable -> P0" and "critical +
		// reachable -> P1" gates never fire. Asset exposure is the authoritative
		// reachability signal we already have. Finding-level flags (future
		// scanner data) still win via OR.
		switch a.Exposure() {
		case asset.ExposurePublic:
			// Publicly accessible from the internet -> internet-reachable.
			ctx.IsInternetAccessible = true
			if ctx.ReachableFromCount == 0 {
				ctx.ReachableFromCount = 1
			}
		case asset.ExposureRestricted, asset.ExposurePrivate:
			// Reachable on an internal/restricted network but not from the
			// public internet. Recorded but, by design, does NOT flip the
			// external-attacker "reachable" gate (see ClassifyPriority).
			ctx.IsNetworkAccessible = true
		case asset.ExposureIsolated, asset.ExposureUnknown:
			// Air-gapped/isolated: not reachable. Unknown: neither, see
			// ReachabilityUnknown below.
		}

		// Attack-path reachability (close-the-loop): an asset sitting on a
		// validated path from a public entry point to a KEV/crown-jewel target is
		// reachable even when its own exposure is private/internal. This makes the
		// exposure-chain engine actually feed prioritization instead of being
		// display-only. Additive — it can only raise reachability, never lower it.
		if reachable[a.ID().String()] {
			ctx.IsInternetAccessible = true
			if ctx.ReachableFromCount == 0 {
				ctx.ReachableFromCount = 1
			}
		}

		// The rule every page uses (asset.InternetFacing): a source reached the
		// asset from the internet, whatever its exposure says. The reason names
		// it when nothing else made the finding reachable.
		if a.IsInternetFacing() && !ctx.IsInternetAccessible {
			ctx.IsInternetAccessible, ctx.ReachedNotPublic = true, true
			if ctx.ReachableFromCount == 0 {
				ctx.ReachableFromCount = 1
			}
		}

		// Threat-model signal (close-the-loop, Part 1): an asset the threat-model
		// engine placed on an OPEN, high-score modeled attack chain is treated as
		// reachable, feeding the same "reachable" gate. Kept as its own field
		// (not folded into IsInternetAccessible) so it raises priority without
		// polluting the persisted is_reachable/attack-surface signal. Additive —
		// only raises, never lowers.
		if threatened[a.ID().String()] {
			ctx.OnOpenThreatPath = true
		}

		// CTEM ownership rule (close-the-loop): a finding on an asset with no
		// assigned owner cannot be safely deprioritized, so it is floored at P2
		// (see vulnerability.applyOwnershipFloor). Only ever set when owner
		// presence was actually looked up (hasOwner != nil) — a nil map means the
		// signal was unavailable, and we leave AssetUnowned false so classification
		// is unchanged rather than mislabelling an owned asset as unowned.
		if hasOwner != nil && !hasOwner[a.ID()] {
			ctx.AssetUnowned = true
		}
	}

	if derived {
		ctx.IsReachable = ctx.IsInternetAccessible
	}

	// Nothing says whether an attacker can reach this finding: the asset's
	// exposure is unknown (or there is no asset) and no attack path, threat
	// path or scanner flag decided it. The classifier then reports
	// reachability as unknown instead of citing unreachability.
	unknownExposure := a == nil || a.Exposure() == asset.ExposureUnknown || a.Exposure() == ""
	ctx.ReachabilityUnknown = unknownExposure && !ctx.IsReachable && !ctx.IsInternetAccessible &&
		!ctx.IsNetworkAccessible && !ctx.OnOpenThreatPath

	return ctx
}

// persistReachability writes the classifier's freshly-derived attacker-
// reachability back onto the finding so the is_reachable column (API field +
// filter) reflects reality instead of always-false. It persists the effective
// internet/attack-path reachability (exposure + attack-path oracle) — NOT the
// threat-model signal, which is a distinct input. Fail-safe: called only when
// the reachability oracle was available (reachable != nil); when it is
// unavailable we leave the finding's flag untouched rather than force a
// possibly-false-negative value. The actual DB write happens via the caller's
// FindingRepository.Update / ingest upsert, both of which include is_reachable.
func persistReachability(f *vulnerability.Finding, pctx vulnerability.PriorityContext, reachable map[string]bool, a *asset.Asset) {
	if reachable == nil || a == nil {
		return
	}
	f.SetReachability(pctx.IsInternetAccessible, pctx.ReachableFromCount)
}

// Default caps for a priority-rule dry run. The dry run reads the tenant's
// open findings in pages, newest first, up to DefaultDryRunCap: below it the
// counts cover the whole tenant; above it the result says it is a sample
// (Capped, with OpenFindings the tenant total), so a large tenant cannot turn
// a preview into an unbounded scan. The sample returned to the UI is bounded
// separately.
const (
	DefaultDryRunCap        = 20000
	DefaultDryRunSampleSize = 25
	dryRunPage              = 1000
)

// DryRunResult is the outcome of evaluating a DRAFT priority rule against the
// tenant's open findings with the REAL classification engine. It is purely
// informational — nothing is mutated or persisted.
type DryRunResult struct {
	Evaluated    int            // findings actually evaluated (asset-backed, non-override)
	OpenFindings int            // the tenant's open findings (evaluated or not)
	Matched      int            // how many the draft rule matched
	Changed      int            // findings whose class would really change (Released included)
	Released     int            // an edit only: findings the saved rule matches and the draft does not, whose class changes
	Floored      int            // matched findings a platform floor kept above the rule's class
	Capped       bool           // true when more open findings exist than were read (a sample)
	Cap          int            // the evaluation cap applied
	Sample       []DryRunSample // a bounded preview of matched findings whose class changes
	Distribution map[string]int // would-be priority-class histogram (P0..P3)
}

// DryRunSample previews a single matched finding in a dry-run result.
type DryRunSample struct {
	FindingID    string
	Title        string
	Severity     string
	CurrentClass string
	WouldBeClass string
}

// DryRunRule evaluates a DRAFT (possibly unsaved) priority override rule against
// the tenant's OPEN findings (new/confirmed/in_progress/fix_applied) using the
// SAME enrichment + engine the classifier uses, and returns exact match counts,
// a would-be class distribution, and a bounded sample of matched findings. The
// would-be class is what the rule really yields: the platform floors and the
// attribution cap apply to it (ruleClassification), and Floored counts the
// matches a floor kept above the rule's class.
//
// It is strictly READ-ONLY: findings are enriched in memory via
// enrichAndContextualize (never persisted) and no rule is stored. It reads up
// to cap open findings, newest first, in pages (a non-positive cap falls back
// to DefaultDryRunCap); when the tenant has more, Capped is set and the counts
// are a sample. sampleSize (non-positive → DefaultDryRunSampleSize) bounds the
// returned sample.
//
// The run covers only the findings the calling request may see (Layer 2 data
// scope plus pentest membership, same rules as the findings list); counts,
// distribution and sample are all computed over that set.
func (s *PriorityClassificationService) DryRunRule(
	ctx context.Context,
	tenantID shared.ID,
	draft *vulnerability.PriorityOverrideRule,
	cap int,
	sampleSize int,
) (DryRunResult, error) {
	return s.dryRun(ctx, tenantID, dryRunRules{draft: draft}, cap, sampleSize)
}

// DryRunRuleEdit is DryRunRule for a saved rule: draft carries its id, creation
// time and rule order. The would-be class is what every active rule gives
// together once the draft replaces the saved one, so a finding that only the
// saved rule matched is seen falling back (Released), and a rule that comes
// first keeps its say.
func (s *PriorityClassificationService) DryRunRuleEdit(
	ctx context.Context,
	tenantID shared.ID,
	draft *vulnerability.PriorityOverrideRule,
	cap int,
	sampleSize int,
) (DryRunResult, error) {
	active, err := s.ruleRepo.ListActiveByTenant(ctx, tenantID)
	if err != nil {
		return DryRunResult{}, fmt.Errorf("load priority rules: %w", err)
	}
	rules := dryRunRules{draft: draft, after: make([]*vulnerability.PriorityOverrideRule, 0, len(active)+1)}
	for _, r := range active {
		if r.ID() == draft.ID() {
			rules.saved = r
			continue
		}
		rules.after = append(rules.after, r)
	}
	// The order of ListActiveByTenant: highest order first, then the oldest, then the id.
	at := slices.IndexFunc(rules.after, func(r *vulnerability.PriorityOverrideRule) bool {
		return cmp.Or(
			cmp.Compare(draft.EvaluationOrder(), r.EvaluationOrder()),
			r.CreatedAt().Compare(draft.CreatedAt()),
			cmp.Compare(r.ID().String(), draft.ID().String()),
		) > 0
	})
	if at < 0 {
		at = len(rules.after)
	}
	rules.after = slices.Insert(rules.after, at, draft)
	return s.dryRun(ctx, tenantID, rules, cap, sampleSize)
}

// dryRunRules is what a dry run compares: the draft alone, or, for an edit,
// the saved rule (nil while it is off) and every rule as it would be after.
type dryRunRules struct {
	draft, saved *vulnerability.PriorityOverrideRule
	after        []*vulnerability.PriorityOverrideRule
}

func (s *PriorityClassificationService) dryRun(
	ctx context.Context,
	tenantID shared.ID,
	rules dryRunRules,
	cap int,
	sampleSize int,
) (DryRunResult, error) {
	if cap <= 0 {
		cap = DefaultDryRunCap
	}
	if sampleSize <= 0 {
		sampleSize = DefaultDryRunSampleSize
	}
	result := DryRunResult{
		Cap:          cap,
		Distribution: map[string]int{"P0": 0, "P1": 0, "P2": 0, "P3": 0},
	}
	// Only what the caller may see: the data scope and the pentest-membership
	// rule the findings list applies (draft pentest findings are also outside
	// the active statuses). An unwired enforcer is an error, not "all".
	filter := vulnerability.NewFindingFilter().WithTenantID(tenantID)
	filter.Statuses = vulnerability.ActiveFindingStatuses()
	filter, err := visibleFilterStrict(ctx, s.dataScope, tenantID, filter)
	if err != nil {
		return DryRunResult{}, err
	}
	sort := pagination.NewSortOption(vulnerability.FindingAllowedSortFields()).Parse("-created_at")
	opts := vulnerability.NewFindingListOptions().WithSort(sort)
	assets := map[shared.ID]*asset.Asset{}
	read := 0
	for pageNum := 1; read < cap; pageNum++ {
		if err := ctx.Err(); err != nil {
			return DryRunResult{}, err
		}
		perPage := min(dryRunPage, cap-read)
		res, err := s.findingRepo.List(ctx, filter, opts, pagination.Pagination{Page: pageNum, PerPage: perPage})
		if err != nil {
			return DryRunResult{}, fmt.Errorf("list open findings: %w", err)
		}
		result.OpenFindings = int(res.Total)
		findings := res.Data
		read += len(findings)
		pageAssets, err := s.dryRunAssets(ctx, tenantID, findings, assets)
		if err != nil {
			return DryRunResult{}, err
		}
		// Reuse the SAME batch enrichment the classifier uses — no reimplementation.
		contexts, _ := s.enrichAndContextualize(ctx, tenantID, findings, pageAssets)
		for _, fc := range contexts {
			s.tallyDryRun(&result, fc, rules, sampleSize)
		}
		if len(findings) < perPage || int64(read) >= res.Total {
			break
		}
	}
	result.Capped = result.OpenFindings > read
	return result, nil
}

// dryRunAssets loads the distinct assets of findings once per dry run (cache
// shared across pages). A missing asset is skipped — the enrichment step then
// drops the finding.
func (s *PriorityClassificationService) dryRunAssets(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding, cache map[shared.ID]*asset.Asset) (map[shared.ID]*asset.Asset, error) {
	page := make(map[shared.ID]*asset.Asset, len(findings))
	for _, f := range findings {
		aid := f.AssetID()
		if aid.IsZero() {
			continue
		}
		a, seen := cache[aid]
		if !seen {
			loaded, err := s.assetRepo.GetByID(ctx, tenantID, aid)
			if err != nil && !errors.Is(err, shared.ErrNotFound) {
				return nil, fmt.Errorf("load asset %s: %w", aid.String(), err)
			}
			a = loaded
			cache[aid] = a
		}
		if a != nil {
			page[aid] = a
		}
	}
	return page, nil
}

// tallyDryRun counts one evaluated finding into a dry-run result.
func (s *PriorityClassificationService) tallyDryRun(result *DryRunResult, fc findingContext, rules dryRunRules, sampleSize int) {
	f, draft, draftClass := fc.finding, rules.draft, rules.draft.PriorityClass()
	result.Evaluated++
	current := s.currentClass(f, fc.pctx)
	wouldBe := current
	matched := draft.Matches(fc.pctx)
	if matched {
		result.Matched++
		c := vulnerability.CapVersionMatch(f, ruleClassification(draft, fc.pctx, false)).Class
		wouldBe = string(c)
		if fc.pctx.HasExploitationEvidence() && (draftClass == vulnerability.PriorityP2 || draftClass == vulnerability.PriorityP3) {
			result.Floored++
		}
	}
	released := rules.saved != nil && !matched && rules.saved.Matches(fc.pctx)
	if rules.after != nil && (matched || released) {
		wouldBe = string(vulnerability.CapVersionMatch(f, classifyContext(rules.after, fc.pctx)).Class)
	}
	result.Distribution[wouldBe]++
	// A match already at the would-be class changes nothing: it is not
	// counted as a change nor shown as "P1 -> P1" in the sample.
	changed := (matched || released) && wouldBe != current
	if changed {
		result.Changed++
		if released {
			result.Released++
		}
	}
	if changed && len(result.Sample) < sampleSize {
		result.Sample = append(result.Sample, DryRunSample{
			FindingID:    f.ID().String(),
			Title:        safetext.RedactSecrets(f.Title()),
			Severity:     string(f.Severity()),
			CurrentClass: current,
			WouldBeClass: wouldBe,
		})
	}
}

// currentClass reports the finding's current priority class: its persisted class
// when already classified, otherwise the default engine's verdict for its context
// (so a never-classified open finding still contributes a sensible bucket to the
// dry-run distribution).
func (s *PriorityClassificationService) currentClass(f *vulnerability.Finding, pctx vulnerability.PriorityContext) string {
	if pc := f.PriorityClass(); pc != nil {
		return string(*pc)
	}
	return string(vulnerability.CapVersionMatch(f, vulnerability.ClassifyPriority(pctx)).Class)
}
