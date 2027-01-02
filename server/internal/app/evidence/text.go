package evidence

import (
	"context"

	evidencedom "github.com/openctemio/openctem/server/pkg/domain/evidence"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pentesttext"
)

// FindingReader reads one finding of a tenant.
type FindingReader interface {
	GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error)
}

// SetFindings wires the reader RevealText needs.
func (s *Service) SetFindings(r FindingReader) { s.findings = r }

// CampaignTeam says whether the caller belongs to the team of a pentest
// finding's campaign (datascope.Enforcer.AssertCampaignTeam). Its client does not.
type CampaignTeam interface {
	AssertCampaignTeam(ctx context.Context, tenantID, findingID shared.ID) error
}

// SetCampaignTeam wires the check RevealText needs.
func (s *Service) SetCampaignTeam(t CampaignTeam) { s.team = t }

// RevealText returns values hidden in the written text of a pentest finding.
// It is Reveal for text the finding keeps itself: the same gates stand before
// it, and it is audited before anything is returned. EvidenceID is not used.
// SECURITY: the client of a pentest campaign gets "not found", also on a finding
// published to them: they see its text with the placeholders.
func (s *Service) RevealText(ctx context.Context, in RevealInput) (map[string]string, error) {
	purpose, err := revealPurpose(in.Purpose)
	if err != nil {
		return nil, err
	}
	in.Purpose = purpose
	want, err := cleanPlaceholders(in.Placeholders)
	if err != nil {
		return nil, err
	}
	if s.findings == nil || s.team == nil {
		return nil, ErrRevealUnavailable
	}
	if err := s.team.AssertCampaignTeam(ctx, in.TenantID, in.FindingID); err != nil {
		return nil, err
	}
	f, err := s.findings.GetByID(ctx, in.TenantID, in.FindingID)
	if err != nil {
		return nil, err
	}
	values, err := pentesttext.Reveal(f, want)
	if err != nil {
		return nil, evidencedom.ErrSecretUnreadable
	}
	if len(values) == 0 {
		return nil, evidencedom.ErrNotFound
	}
	revealed := make([]string, 0, len(values))
	for _, p := range want {
		if _, ok := values[p]; ok {
			revealed = append(revealed, p)
		}
	}
	if err := s.record(ctx, in, revealedFrom{what: "finding text", meta: map[string]any{"field": "text"}}, revealed); err != nil {
		return nil, err
	}
	return values, nil
}

// revealedFrom says where revealed values came from, for the audit event and
// the finding's timeline.
type revealedFrom struct {
	what string
	meta map[string]any
}

func fromEvidence(rec *evidencedom.Record) revealedFrom {
	return revealedFrom{what: "finding evidence", meta: map[string]any{"evidence_id": rec.ID.String(), "kind": rec.Kind}}
}
