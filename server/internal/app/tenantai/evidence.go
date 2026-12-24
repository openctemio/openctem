package tenantai

import (
	"context"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The switch "Send what the scanner recorded" of one model connection
// (docs/specs/ai-evidence.md). It is off until an administrator turns it on
// for the connection in use, after a step-up; the choice belongs to one
// provider and address, or to the platform's model as it is marked.

// EvidenceSource builds the evidence of a finding (*aievidence.Service).
type EvidenceSource interface {
	ForFinding(ctx context.Context, f *vulnerability.Finding, conn tenant.AIConnection, ceiling aipolicy.Class, hosts []string) (aievidence.Evidence, error)
}

// EvidenceInput names the connection the person confirmed.
type EvidenceInput struct {
	Connection string
	Provider   string
	BaseURL    string
	Mark       string
	// Version is the ConnectionView.Version shown to the person: it covers the
	// model, the sign-in, the extra headers and the authority.
	Version string
}

// Errors of the evidence switch.
var (
	ErrEvidenceNotOffered  = fmt.Errorf("%w: turn on AI with your own provider or the platform's model first", shared.ErrValidation)
	ErrEvidenceUnavailable = fmt.Errorf("%w: evidence setting not wired", shared.ErrInternal)
)

// SetEvidence wires the source of evidence and the store of the switch.
// Without them no connection gets any.
func (s *MaskingService) SetEvidence(source EvidenceSource, store tenant.AIEvidenceRepository) {
	s.evidence, s.evidenceStore = source, store
}

// AllowEvidence turns the switch on for the connection in use.
func (s *MaskingService) AllowEvidence(ctx context.Context, tenantID string, in EvidenceInput, actx auditapp.AuditContext) (MaskingView, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return MaskingView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	if s.settings == nil || s.evidenceStore == nil {
		return MaskingView{}, ErrEvidenceUnavailable
	}
	set, err := s.current(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	conn := set.Connection()
	switch {
	case !conn.MayHaveEvidence():
		return MaskingView{}, ErrEvidenceNotOffered
	case string(conn.ID) != in.Connection || string(conn.Provider) != in.Provider || conn.BaseURL != in.BaseURL || conn.Mark != in.Mark,
		in.Version == "" || in.Version != connectionVersion(set):
		return MaskingView{}, tenant.ErrAIConnectionChanged
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	g := tenant.AIEvidenceGrant{Provider: conn.Provider, BaseURL: conn.BaseURL, Model: conn.Model, Mark: conn.Mark, UpdatedAt: &now, UpdatedBy: actx.ActorID}
	if err := s.evidenceStore.AllowEvidence(ctx, tid, conn.ID, g, set.UpdatedAt); err != nil {
		return MaskingView{}, err
	}
	to := connectionName(conn)
	const title = "The AI model gets scanner data"
	what := "requests and answers, output of tools and package versions may be sent to " + to + "; login data is removed first"
	actx.TenantID = tenantID
	s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAIEvidenceAllowed, audit.ResourceTypeTenant, tenantID).
		WithMetadata("connection", string(conn.ID)).WithMetadata("provider", string(conn.Provider)).WithMetadata(metaBaseURL, conn.BaseURL).
		WithMetadata("loosened", true).WithMessage(title+": "+what).WithSeverity(audit.SeverityCritical))
	if s.notifier != nil {
		s.notifier.NotifyPolicyLoosenedWith(ctx, tenantID, actx, "settings.ai_evidence_allowed", title, what, "/settings/ai#ai-masking", "address", to)
	}
	return s.storedView(ctx, tid)
}

func connectionName(c tenant.AIConnection) string {
	switch {
	case c.ID == tenant.AIConnectionPlatform:
		return "the platform's model"
	case c.BaseURL != "":
		return c.BaseURL
	}
	return string(c.Provider)
}

// StopEvidence turns it off from the next question on.
func (s *MaskingService) StopEvidence(ctx context.Context, tenantID string, actx auditapp.AuditContext) (MaskingView, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return MaskingView{}, fmt.Errorf("%w: invalid id format", shared.ErrValidation)
	}
	if s.evidenceStore == nil {
		return MaskingView{}, ErrEvidenceUnavailable
	}
	cur, err := s.repo.GetMasking(ctx, tid)
	if err != nil {
		return MaskingView{}, err
	}
	// Written also when the read shows none: another administrator may have
	// turned it on since.
	if err := s.evidenceStore.StopEvidence(ctx, tid); err != nil {
		return MaskingView{}, err
	}
	actx.TenantID = tenantID
	for id, g := range cur.Evidence {
		s.logAudit(ctx, actx, auditapp.NewSuccessEvent(audit.ActionAIEvidenceStopped, audit.ResourceTypeTenant, tenantID).
			WithMetadata("connection", string(id)).WithMetadata(metaBaseURL, g.BaseURL).
			WithMessage("The organization's AI model no longer gets what scanners recorded").WithSeverity(audit.SeverityMedium))
	}
	return s.storedView(ctx, tid)
}
