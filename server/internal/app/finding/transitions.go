package finding

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	lc "github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Every status change a person or a delegated actor makes goes through the
// transition engine (vulnerability.EvaluateTransition). This file loads the
// facts the engine needs, maps its decision to the errors the paths answer
// with, and serves the allowed moves of a finding and the bulk dry run.

// TransitionPermissions are the finding permissions the caller holds.
type TransitionPermissions struct {
	Status   bool // findings:status
	Verify   bool // findings:verify
	FixApply bool // findings:fix_apply
	Triage   bool // findings:triage
	Write    bool // findings:write or findings:request
	Approve  bool // findings:approve
}

// transitionActor is the engine actor of a request: a workflow when the
// context carries an explicit system move, a person when actorID is a user,
// otherwise an organization API key.
func transitionActor(ctx context.Context, actorID string, p TransitionPermissions) vulnerability.TransitionActor {
	a := vulnerability.TransitionActor{
		Kind:      vulnerability.TransitionActorAPIKey,
		CanStatus: p.Status, CanVerify: p.Verify, CanFixApply: p.FixApply, CanTriage: p.Triage, CanWrite: p.Write, CanApprove: p.Approve,
	}
	// A verified Jira/GitHub webhook is the ticket actor: the engine lets it
	// report work state only (never a close).
	if _, ok := vulnerability.TicketInboundFrom(ctx); ok {
		a.Kind = vulnerability.TransitionActorTicket
		return a
	}
	if isSystemMove(ctx) {
		a.Kind = vulnerability.TransitionActorWorkflow
		return a
	}
	if uid, err := shared.IDFromString(actorID); err == nil && !uid.IsZero() {
		a.Kind, a.UserID = vulnerability.TransitionActorPerson, uid
	}
	return a
}

// transitionFacts loads, for each finding, what a decision about moving it
// to target needs: whether the actor may claim its fix (only for a fix
// claim) and whether its verification checklist is complete (only for a
// resolve). target "" loads both (the allowed-moves list).
func (s *VulnerabilityService) transitionFacts(ctx context.Context, tenantID shared.ID, a vulnerability.TransitionActor,
	findings []*vulnerability.Finding, target vulnerability.FindingStatus,
) (map[shared.ID]vulnerability.TransitionFacts, error) {
	out := make(map[shared.ID]vulnerability.TransitionFacts, len(findings))
	// Without an ownership checker wired (some tests compose the service
	// without one) every finding counts as the person's, as before the
	// engine; the composition root always wires it.
	var claimable map[shared.ID]bool
	starting := target == vulnerability.FindingStatusInProgress && !a.CanStatus
	if (target == "" || target == vulnerability.FindingStatusFixApplied || starting) && a.IsPerson() && s.fixAppliers != nil && len(findings) > 0 {
		claimable = s.fixAppliers(ctx, tenantID, a.UserID, findings)
	}
	taskOnly := s.taskOwnerOnly(ctx, tenantID, a, findings)
	proof := ""
	if target == "" || target == vulnerability.FindingStatusResolved {
		proof = s.proofToClose(ctx, tenantID)
	}
	var fixers map[shared.ID]Fixer
	if (target == "" || target == vulnerability.FindingStatusResolved) && a.IsPerson() {
		ids := make([]shared.ID, 0, len(findings))
		for _, f := range findings {
			ids = append(ids, f.ID())
		}
		var err error
		if fixers, err = s.Fixers(ctx, tenantID, a.UserID, ids); err != nil {
			return nil, err
		}
	}
	for _, f := range findings {
		facts := transitionFactsOf(f)
		facts.Fixer, facts.OtherVerifier = fixers[f.ID()].UserID, fixers[f.ID()].OtherVerifier
		facts.ProofToClose = proof
		facts.TaskOwnerOnly = taskOnly[f.ID()]
		facts.CanClaimFix = s.fixAppliers == nil || claimable[f.ID()]
		if (target == "" || target == vulnerability.FindingStatusResolved) && s.db != nil {
			if err := loadResolveEvidence(ctx, s.db, tenantID, f.ID(), &facts); err != nil {
				return nil, err
			}
		}
		out[f.ID()] = facts
	}
	return out, nil
}

// proofToClose is the organization's "Proof needed to close" level. No
// reader wired, or a read failure, is empty: the strictest rule.
func (s *VulnerabilityService) proofToClose(ctx context.Context, tenantID shared.ID) string {
	if s.closureSettings == nil {
		return ""
	}
	cs, err := s.closureSettings.GetClosureSettings(ctx, tenantID.String())
	if err != nil || cs == nil {
		s.logger.Warn("proof to close: could not read the closing policy, asking for proof", "tenant_id", tenantID.String(), "error", err)
		return ""
	}
	return string(cs.EffectiveProofToClose())
}

// transitionFactsOf is the facts of a finding itself; the caller adds what
// depends on the actor (CanClaimFix) and on other rows (ChecklistComplete).
func transitionFactsOf(f *vulnerability.Finding) vulnerability.TransitionFacts {
	return vulnerability.TransitionFacts{
		Status: f.Status(), Source: f.Source(), Severity: f.Severity(),
		PriorityClass: priorityClassString(f), IsKEV: f.IsInKEV(),
	}
}

// personActor is a signed-in person on an action route, holding the
// permission that route requires.
func personActor(uid shared.ID, p TransitionPermissions) vulnerability.TransitionActor {
	return vulnerability.TransitionActor{
		Kind: vulnerability.TransitionActorPerson, UserID: uid,
		CanStatus: p.Status, CanVerify: p.Verify, CanFixApply: p.FixApply, CanTriage: p.Triage, CanWrite: p.Write, CanApprove: p.Approve,
	}
}

func priorityClassString(f *vulnerability.Finding) string {
	if pc := f.PriorityClass(); pc != nil {
		return string(*pc)
	}
	return ""
}

// transitionError maps a decision to the error the status paths answer with,
// in the order a caller fixes them: use the approval or duplicate flow, get
// the missing permission, pick a legal move, add the note, then whose
// finding it is. nil when the move is allowed and every input it needs is
// there (note is the request's note).
func transitionError(d vulnerability.TransitionDecision, note string) error {
	// A task owner without the finding in scope never reaches an approval
	// flow or a picker: the move is refused outright.
	for _, b := range d.Blocked {
		if b.Code == vulnerability.BlockNotInScope {
			return d.Err()
		}
	}
	switch d.Mode {
	case vulnerability.TransitionRequest:
		return &vulnerability.ApprovalRequiredError{Status: d.To}
	case vulnerability.TransitionPicker:
		return vulnerability.ErrDuplicateNeedsCanonical
	}
	has := func(code, perm string) bool {
		for _, b := range d.Blocked {
			if b.Code == code && (perm == "" || b.Params["permission"] == perm) {
				return true
			}
		}
		return false
	}
	switch {
	case has(vulnerability.BlockPentestModule, ""):
		return d.Err()
	case has(vulnerability.BlockMissingPermission, "findings:verify"):
		return ErrResolveRequiresVerify
	case has(vulnerability.BlockMissingPermission, "findings:fix_apply"):
		return ErrFixApplyRequiresPermission
	case has(vulnerability.BlockMissingPermission, "findings:approve"):
		return ErrRevokeRequiresApprove
	case has(vulnerability.BlockTicketCannotClose, ""), has(vulnerability.BlockNotALifecycleMove, ""), has(vulnerability.BlockDecidedStatus, ""):
		return d.Err()
	}
	for _, r := range d.Requires {
		if r == vulnerability.RequireNote && strings.TrimSpace(note) == "" {
			return ErrNoteRequired
		}
	}
	switch {
	case has(vulnerability.BlockNotAPerson, ""):
		return ErrFixApplyNotAPerson
	case has(vulnerability.BlockNotFixOwner, ""):
		return ErrFixApplyNotYours
	}
	return d.Err()
}

// ListFindingTransitions returns every move the lifecycle has from the
// finding's status with the caller's decision for each: allowed, how, which
// inputs it needs, or why not. The finding must be in the caller's tenant
// and data scope (404 otherwise, never 403).
func (s *VulnerabilityService) ListFindingTransitions(ctx context.Context, tenantID, findingID, actorID string,
	perms TransitionPermissions,
) ([]lc.Decision, vulnerability.FindingStatus, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	fid, err := shared.IDFromString(findingID)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	f, err := s.findingRepo.GetByID(ctx, tid, fid)
	if err != nil {
		return nil, "", err
	}
	if err := s.assertMayWorkOn(ctx, tid, f); err != nil {
		return nil, "", err
	}
	a := transitionActor(ctx, actorID, perms)
	facts, err := s.transitionFacts(ctx, tid, a, []*vulnerability.Finding{f}, "")
	if err != nil {
		return nil, "", err
	}
	cands, err := s.lifecycleCandidates(ctx, tid)
	if err != nil {
		return nil, "", err
	}
	lf := lifecycleFacts(f, facts[f.ID()])
	scheme := lc.SelectScheme(cands, lf.ConditionFacts())
	return lc.AvailableMoves(scheme, lf, lifecycleActor(ctx, a)), f.Status(), nil
}

// assertMayWorkOn is "may this caller work on this finding" for one finding by
// id: assertFindingScope (the asset in the data scope, or a fix move by the
// owner of a task on it) or the finding in findingsMayWorkOn, which adds its
// assignee. It grants no permission: the role still decides what is done. A
// pentest finding is its campaign's, and nothing about the asset changes.
func (s *VulnerabilityService) assertMayWorkOn(ctx context.Context, tenantID shared.ID, f *vulnerability.Finding) error {
	refused := s.assertFindingScope(ctx, f)
	if refused == nil || isPentest(f) {
		return refused
	}
	mine, err := s.findingsMayWorkOn(ctx, tenantID, []*vulnerability.Finding{f})
	if err != nil {
		return err
	}
	if _, ok := mine[f.ID()]; !ok {
		return refused
	}
	return nil
}

// MaxTransitionEvaluate caps the findings of one dry run (the bulk status cap).
const MaxTransitionEvaluate = 100

// EvaluatedTransition is the dry-run decision for one finding. NotFound is
// set (and Decision empty) for an id that is not a finding the caller can
// see: another tenant's, out of the caller's data scope, or absent.
type EvaluatedTransition struct {
	FindingID string       `json:"finding_id"`
	NotFound  bool         `json:"not_found,omitempty"`
	Decision  *lc.Decision `json:"decision,omitempty"`
}

// EvaluateFindingTransitions is the bulk dry run: for each finding, whether
// the caller may move it to target and why not. It changes nothing.
func (s *VulnerabilityService) EvaluateFindingTransitions(ctx context.Context, tenantID string, findingIDs []string,
	target, subStatusID, actorID string, perms TransitionPermissions,
) ([]EvaluatedTransition, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	to, err := vulnerability.ParseFindingStatus(target)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", shared.ErrValidation, err)
	}
	subID, err := parseSubStatus(subStatusID)
	if err != nil {
		return nil, err
	}
	if len(findingIDs) == 0 || len(findingIDs) > MaxTransitionEvaluate {
		return nil, fmt.Errorf("%w: finding_ids must hold 1 to %d ids", shared.ErrValidation, MaxTransitionEvaluate)
	}
	ids := make([]shared.ID, 0, len(findingIDs))
	for _, raw := range findingIDs {
		id, err := shared.IDFromString(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid finding id %q", shared.ErrValidation, raw)
		}
		ids = append(ids, id)
	}
	findings, err := s.findingRepo.GetByIDs(ctx, tid, ids)
	if err != nil {
		return nil, fmt.Errorf("failed to read findings: %w", err)
	}
	a := transitionActor(ctx, actorID, perms)
	visible, err := s.visibleForMove(ctx, tid, a, findings)
	if err != nil {
		return nil, err
	}
	list := make([]*vulnerability.Finding, 0, len(visible))
	for _, f := range visible {
		list = append(list, f)
	}
	facts, err := s.transitionFacts(ctx, tid, a, list, to)
	if err != nil {
		return nil, err
	}
	cands, err := s.lifecycleCandidates(ctx, tid)
	if err != nil {
		return nil, err
	}
	la := lifecycleActor(ctx, a)
	out := make([]EvaluatedTransition, 0, len(ids))
	for _, id := range ids {
		f, ok := visible[id]
		if !ok {
			out = append(out, EvaluatedTransition{FindingID: id.String(), NotFound: true})
			continue
		}
		d, _ := lifecycleDecision(cands, f, facts[f.ID()], la, lc.Target{Status: to, SubStatus: subID})
		out = append(out, EvaluatedTransition{FindingID: id.String(), Decision: &d})
	}
	return out, nil
}

// findingsMayWorkOn keeps, by id, the findings the caller may work on: those
// on an asset in their data scope and those assigned to them, never one on a
// private program's asset hidden from them, and a pentest finding only through
// its campaign. It is the one rule for bulk and for a finding by id.
func (s *VulnerabilityService) findingsMayWorkOn(ctx context.Context, tenantID shared.ID, findings []*vulnerability.Finding,
) (map[shared.ID]*vulnerability.Finding, error) {
	out := make(map[shared.ID]*vulnerability.Finding, len(findings))
	if s.dataScope == nil {
		for _, f := range findings {
			out[f.ID()] = f
		}
		return out, nil
	}
	assetIDs := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		assetIDs = append(assetIDs, f.AssetID())
	}
	inScope, err := s.dataScope.FindingFilterForCaller(ctx, tenantID, assetIDs)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve data scope: %w", err)
	}
	opens, err := campaignFilter(ctx, s.dataScope, tenantID, findings)
	if err != nil {
		return nil, err
	}
	for _, f := range findings {
		if inScope(f.AssetID(), f.AssignedTo()) && opens(f) {
			out[f.ID()] = f
		}
	}
	return out, nil
}

// bulkRefusalReason is the reason a bulk row reports for a refused finding:
// the engine's sentence without the error kind prefix.
func bulkRefusalReason(err error) string {
	var ar *vulnerability.ApprovalRequiredError
	if errors.As(err, &ar) {
		return ar.UserMessage()
	}
	msg := err.Error()
	for _, kind := range []error{shared.ErrValidation, shared.ErrForbidden} {
		msg = strings.TrimPrefix(msg, kind.Error()+": ")
	}
	return msg
}

// loadResolveEvidence adds to facts the proof a resolve may rest on: the
// finding's verification checklist (complete, and by whom) and whether its
// latest completed retest confirmed the fix. Only evidence newer than the
// finding's last reopen and last sighting counts: a regression, or a scan
// that still sees the finding, makes earlier proof stale, so a critical
// finding that came back cannot be closed on the evidence of the previous
// fix. Tenant-scoped reads.
func loadResolveEvidence(ctx context.Context, db *sql.DB, tenantID, findingID shared.ID, facts *vulnerability.TransitionFacts) error {
	ev, err := readResolveEvidence(ctx, db, tenantID, findingID)
	if err != nil {
		return err
	}
	if ev.ChecklistComplete && ev.ChecklistFresh {
		facts.ChecklistComplete = true
		facts.ChecklistCompletedBy = ev.ChecklistCompletedBy
	}
	facts.RetestConfirmedFixed = ev.RetestOutcome == "confirmed_fixed" && ev.RetestFresh
	return nil
}

// resolveEvidence is the stored proof a resolve may rest on, with whether
// each piece is newer than the evidence horizon (the later of the last reopen
// and the last sighting).
type resolveEvidence struct {
	ChecklistExists      bool
	ChecklistComplete    bool
	ChecklistFresh       bool
	ChecklistIncomplete  []string // items not yet satisfied
	ChecklistCompletedBy shared.ID
	ChecklistCompletedAt *time.Time
	RetestOutcome        string
	RetestCompletedAt    *time.Time
	RetestFresh          bool
}

// readResolveEvidence reads the checklist and the latest completed retest of
// a finding. Tenant-scoped reads.
func readResolveEvidence(ctx context.Context, db *sql.DB, tenantID, findingID shared.ID) (resolveEvidence, error) {
	var ev resolveEvidence
	var since sql.NullTime
	err := db.QueryRowContext(ctx, `
		SELECT GREATEST(last_reopened_at, last_seen_at) FROM findings
		WHERE tenant_id = $1 AND id = $2`, tenantID.String(), findingID.String()).Scan(&since)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ev, fmt.Errorf("read finding evidence horizon: %w", err)
	}
	fresh := func(at *time.Time) bool {
		return at != nil && (!since.Valid || at.After(since.Time))
	}

	checklist, err := loadVerificationChecklist(ctx, db, tenantID, findingID)
	if err != nil {
		return ev, err
	}
	if checklist != nil && checklist.FindingID() == findingID {
		ev.ChecklistExists = true
		ev.ChecklistIncomplete = checklist.IncompleteItems()
		ev.ChecklistComplete = checklist.IsComplete()
		ev.ChecklistCompletedAt = checklist.CompletedAt()
		ev.ChecklistFresh = fresh(checklist.CompletedAt())
		if by := checklist.CompletedBy(); by != nil {
			ev.ChecklistCompletedBy = *by
		}
	}
	var (
		outcome     sql.NullString
		completedAt sql.NullTime
	)
	err = db.QueryRowContext(ctx, `
		SELECT outcome, completed_at FROM finding_retests
		WHERE tenant_id = $1 AND finding_id = $2 AND status = 'completed'
		ORDER BY completed_at DESC NULLS LAST
		LIMIT 1`, tenantID.String(), findingID.String()).Scan(&outcome, &completedAt)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ev, fmt.Errorf("read latest retest: %w", err)
	}
	ev.RetestOutcome = outcome.String
	if completedAt.Valid {
		t := completedAt.Time
		ev.RetestCompletedAt = &t
	}
	ev.RetestFresh = fresh(ev.RetestCompletedAt)
	return ev, nil
}

// recheckClosedWithoutProof queues a re-check of a critical or high finding
// a person closed without proof because the organization lets them (Proof
// needed to close below its tier; research note 549 OD-5): the close stays
// marked attested ("closed without proof"), and a re-check that still
// finds the issue reopens it, as a later covering scan would. Best effort,
// where a re-check exists (the proof-of-fix queue picks the finding's
// retest or validation).
func (s *VulnerabilityService) recheckClosedWithoutProof(ctx context.Context, f *vulnerability.Finding, to vulnerability.FindingStatus,
	closure vulnerability.Closure, facts vulnerability.TransitionFacts,
) {
	if to != vulnerability.FindingStatusResolved || s.proofOfFix == nil ||
		(closure.Verification != vulnerability.VerificationAttested && closure.Verification != vulnerability.VerificationClosedByFixer) {
		return
	}
	tier := vulnerability.FindingRiskTier(facts.Severity, facts.PriorityClass, facts.IsKEV)
	if tier == vulnerability.RiskTierStandard || vulnerability.ProofNeeded(facts.ProofToClose, tier) {
		return
	}
	if n := s.proofOfFix(ctx, f.TenantID(), []shared.ID{f.ID()}); n > 0 {
		s.logger.Info("re-check queued for a finding closed without proof",
			"tenant_id", f.TenantID().String(), "finding_id", f.ID().String(), "tier", string(tier))
	}
}
