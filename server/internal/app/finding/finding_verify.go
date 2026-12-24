package finding

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/activity"
	"github.com/openctemio/openctem/server/internal/app/audit"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Verifying a resolved finding is a second pair of eyes on the fix. Only a
// resolved finding can be verified; the first verifier is kept; the person who
// resolved it does not verify it while another person in the organization may
// (holds findings:verify and has the finding in their data scope). In a
// one-person organization nobody else may, so the resolver verifies their own
// fix and the audit row and the timeline say so (self_verified). Every verify
// writes a finding.verified audit row and a timeline entry.

// FindingVerifierDirectory lists the members who may verify findings: owners,
// admins and holders of findings:verify, each with an active account and
// membership. Implemented by *postgres.ScopeActorRepository.
type FindingVerifierDirectory interface {
	FindingVerifiers(ctx context.Context, tenantID shared.ID) ([]FindingApprover, error)
}

// findingVerifierWriter is the repository's one-statement write of a verifier
// (implemented by *postgres.FindingRepository).
type findingVerifierWriter interface {
	MarkVerified(ctx context.Context, tenantID, findingID, verifiedBy shared.ID, at time.Time) (bool, error)
}

// SetVerifierDirectory wires who may verify. Without it the person who
// resolved a finding is always refused as its verifier (fail closed).
func (s *VulnerabilityService) SetVerifierDirectory(d FindingVerifierDirectory) {
	s.verifierDir = d
}

// anotherVerifierExists reports whether a person other than exclude may
// verify the finding. An error or a missing directory answers true: the
// resolver is then refused rather than let through.
func (s *VulnerabilityService) anotherVerifierExists(ctx context.Context, tid, findingID, exclude shared.ID) bool {
	all, ok := s.verifiers(ctx, tid)
	return !ok || s.anotherVerifierOf(ctx, all, tid, findingID, exclude)
}

// verifiers lists who may verify in the organization; ok is false when that
// cannot be read (callers then assume someone else can).
func (s *VulnerabilityService) verifiers(ctx context.Context, tid shared.ID) (all []FindingApprover, ok bool) {
	if s.verifierDir == nil {
		return nil, false
	}
	all, err := s.verifierDir.FindingVerifiers(ctx, tid)
	if err != nil {
		s.logger.Warn("verify: list verifiers", "error", logger.SanitizeError(err))
		return nil, false
	}
	return all, true
}

func (s *VulnerabilityService) anotherVerifierOf(ctx context.Context, all []FindingApprover, tid, findingID, exclude shared.ID) bool {
	for _, v := range all {
		uid, err := shared.IDFromString(v.UserID)
		if err != nil || uid == exclude {
			continue
		}
		if s.dataScope != nil {
			if err := s.dataScope.AssertFindingForUser(ctx, tid, uid, findingID); err != nil {
				if !errors.Is(err, shared.ErrNotFound) {
					s.logger.Warn("verify: data scope", "error", logger.SanitizeError(err))
				}
				continue
			}
		}
		return true
	}
	return false
}

// checkVerifier applies the four-eyes rule. It returns whether the verifier
// is verifying their own resolution (allowed only as the sole verifier).
func (s *VulnerabilityService) checkVerifier(ctx context.Context, f *vulnerability.Finding, verifier shared.ID) (selfVerified bool, err error) {
	// "Verified" is never the fixer's own word, whoever closed the finding.
	fixers, err := s.Fixers(ctx, f.TenantID(), verifier, []shared.ID{f.ID()})
	if err != nil {
		return false, err
	}
	if fixers[f.ID()].UserID == verifier {
		return false, vulnerability.ErrVerifierIsFixClaimer
	}
	rb := f.ResolvedBy()
	if rb == nil || *rb != verifier {
		return false, nil
	}
	if s.anotherVerifierExists(ctx, f.TenantID(), f.ID(), verifier) {
		return false, vulnerability.ErrVerifierIsResolver
	}
	return true, nil
}

// recordVerified writes the audit row and the timeline entry of a verify.
func (s *VulnerabilityService) recordVerified(ctx context.Context, f *vulnerability.Finding, verifier shared.ID, selfVerified bool) {
	actorID := verifier.String()
	msg := "Finding fix verified"
	sev := auditdom.SeverityMedium
	if selfVerified {
		msg = "Finding fix verified by the person who resolved it (the only person who can verify)"
		sev = auditdom.SeverityHigh
	}
	if s.auditService != nil {
		event := audit.NewSuccessEvent(auditdom.ActionFindingVerified, auditdom.ResourceTypeFinding, f.ID().String()).
			WithResourceName(f.Title()).
			WithMessage(msg).
			WithMetadata("verified_by", actorID).
			WithMetadata("self_verified", selfVerified).
			WithMetadata("severity", f.Severity().String()).
			WithMetadata("asset_id", f.AssetID().String()).
			WithSeverity(sev)
		if rb := f.ResolvedBy(); rb != nil {
			event = event.WithMetadata("resolved_by", rb.String())
		}
		actx := audit.AuditContext{TenantID: f.TenantID().String(), ActorID: actorID}
		if err := s.auditService.LogEvent(ctx, actx, event); err != nil {
			s.logger.Warn("failed to audit finding verification", "finding_id", f.ID().String(), "error", err)
		}
	}
	if s.activityService != nil {
		changes := map[string]any{"verified_by": actorID, "self_verified": selfVerified, "message": msg}
		if _, err := s.activityService.RecordActivity(ctx, activity.RecordActivityInput{
			TenantID:     f.TenantID().String(),
			FindingID:    f.ID().String(),
			ActivityType: string(vulnerability.ActivityVerified),
			ActorID:      &actorID,
			ActorType:    string(vulnerability.ActorTypeUser),
			Changes:      changes,
			Source:       string(vulnerability.SourceAPI),
		}); err != nil {
			s.logger.Warn("failed to record verification activity", "error", logger.SanitizeError(err))
		}
	}
}

// FixClaimReader answers who last marked a fix applied
// (*postgres.FindingRepository).
type FixClaimReader interface {
	// FixClaimers returns, per finding, the last person who marked its fix
	// applied since it was last reopened after a close.
	FixClaimers(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]shared.ID, error)
}

// Fixer is who fixed a finding, as one person sees it.
type Fixer struct {
	// UserID is the last person who marked the fix applied.
	UserID shared.ID
	// OtherVerifier: someone other than the asking person can verify the
	// finding (read only when that person is the fixer).
	OtherVerifier bool
}

// Fixers implements StatusEffects. An unreadable claim is an error (nothing
// closes on it); an unreadable list of verifiers assumes someone else can.
func (s *VulnerabilityService) Fixers(ctx context.Context, tenantID, userID shared.ID, ids []shared.ID) (map[shared.ID]Fixer, error) {
	r, ok := s.findingRepo.(FixClaimReader)
	if !ok || len(ids) == 0 {
		return nil, nil
	}
	claimers, err := r.FixClaimers(ctx, tenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("read who marked the fix applied: %w", err)
	}
	out := make(map[shared.ID]Fixer, len(claimers))
	var mine []shared.ID
	for id, claimer := range claimers {
		out[id] = Fixer{UserID: claimer}
		if claimer == userID {
			mine = append(mine, id)
		}
	}
	alone := s.nobodyElseVerifies(ctx, tenantID, userID, mine)
	for _, id := range mine {
		out[id] = Fixer{UserID: userID, OtherVerifier: !alone[id]}
	}
	return out, nil
}

// nobodyElseVerifies returns the findings no other member can verify. Each
// verifier is asked once for every finding still open to question, and it
// stops when none is left: usually after the first, an owner.
func (s *VulnerabilityService) nobodyElseVerifies(ctx context.Context, tid, userID shared.ID, ids []shared.ID) map[shared.ID]bool {
	if len(ids) == 0 {
		return nil
	}
	all, ok := s.verifiers(ctx, tid)
	if !ok {
		return nil
	}
	left := make(map[shared.ID]bool, len(ids))
	for _, id := range ids {
		left[id] = true
	}
	for _, v := range all {
		uid, err := shared.IDFromString(v.UserID)
		if err != nil || uid == userID {
			continue
		}
		if s.dataScope == nil {
			return nil
		}
		scope, err := s.dataScope.ForUser(ctx, tid, uid)
		if err != nil {
			s.logger.Warn("verify: data scope", "error", logger.SanitizeError(err))
			return nil
		}
		rest := make([]shared.ID, 0, len(left))
		for id := range left {
			rest = append(rest, id)
		}
		sees, err := s.dataScope.FilterFindings(ctx, scope, rest)
		if err != nil {
			s.logger.Warn("verify: data scope", "error", logger.SanitizeError(err))
			return nil
		}
		for _, id := range rest {
			if sees(id) {
				delete(left, id)
			}
		}
		if len(left) == 0 {
			return nil
		}
	}
	return left
}

// AuthorMayNotClose implements StatusEffects: which of ids userID, as the
// fixer, may not close on their own word (a VEX "fixed" statement), under the
// same rule as a status change.
func (s *VulnerabilityService) AuthorMayNotClose(ctx context.Context, tenantID, userID shared.ID, ids []shared.ID) (map[shared.ID]bool, error) {
	fixers, err := s.Fixers(ctx, tenantID, userID, ids)
	if err != nil {
		return nil, err
	}
	var mine []shared.ID
	for id, f := range fixers {
		if f.UserID == userID && f.OtherVerifier {
			mine = append(mine, id)
		}
	}
	if len(mine) == 0 {
		return nil, nil
	}
	found, err := s.findingRepo.GetByIDs(ctx, tenantID, mine)
	if err != nil {
		return nil, err
	}
	actor := personActor(userID, TransitionPermissions{Verify: true})
	facts, err := s.transitionFacts(ctx, tenantID, actor, found, vulnerability.FindingStatusResolved)
	if err != nil {
		return nil, err
	}
	out := map[shared.ID]bool{}
	for _, f := range found {
		if vulnerability.FixerClosesAlone(actor, facts[f.ID()]) {
			out[f.ID()] = true
		}
	}
	return out, nil
}

// fixers is Fixers for the verify actions.
func (s *FindingActionsService) fixers(ctx context.Context, tid, uid shared.ID, ids []shared.ID) (map[shared.ID]Fixer, error) {
	if s.statusEffects == nil {
		return nil, nil
	}
	return s.statusEffects.Fixers(ctx, tid, uid, ids)
}

// verifiesOwnFix refuses the verify actions to the fixer while someone else
// can verify: "verified" means a second person, whatever the level.
func verifiesOwnFix(f Fixer, uid shared.ID) *ActionRefusal {
	if f.UserID != uid || !f.OtherVerifier {
		return nil
	}
	return &ActionRefusal{Code: RefusalFixClaimer, err: vulnerability.ErrVerifierIsFixClaimer}
}

// parsedIDs keeps the well-formed ids; the others are refused one by one later.
func parsedIDs(raw []string) []shared.ID {
	out := make([]shared.ID, 0, len(raw))
	for _, r := range raw {
		if id, err := shared.IDFromString(r); err == nil {
			out = append(out, id)
		}
	}
	return out
}
