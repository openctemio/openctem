package finding

import (
	"context"
	"errors"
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
	if s.verifierDir == nil {
		return true
	}
	all, err := s.verifierDir.FindingVerifiers(ctx, tid)
	if err != nil {
		s.logger.Warn("verify: list verifiers", "error", logger.SanitizeError(err))
		return true
	}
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
