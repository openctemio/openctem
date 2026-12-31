package finding

// Keeping a decision under review
// (server/docs/architecture/finding-status-lifecycle.md, "Keep the decision").

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// SetDecisionKeepStore wires the open review flags and the keep action.
func (s *VulnerabilityService) SetDecisionKeepStore(store vulnerability.DecisionKeepStore) {
	s.decisionKeep = store
}

// OpenDecisionReviews lists the open review flags ("Needs a second look") of
// a finding the caller may see (out of data scope: not found).
func (s *VulnerabilityService) OpenDecisionReviews(ctx context.Context, tenantID, findingID string) ([]vulnerability.DecisionReview, error) {
	f, err := s.viewableFinding(ctx, tenantID, findingID)
	if err != nil {
		return nil, err
	}
	if s.decisionKeep == nil {
		return []vulnerability.DecisionReview{}, nil
	}
	return s.decisionKeep.OpenDecisionReviews(ctx, f.TenantID(), f.ID())
}

// KeepDecisionCommand is a person keeping a finding's decision.
type KeepDecisionCommand struct {
	TenantID   string
	FindingID  string
	ActorID    string
	ActorEmail string
	Note       string
}

// KeepDecision keeps a finding's decision under review: every open review
// flag clears and the decision stands, with a timeline entry and an audit
// row. The route requires findings:approve; here the finding must be in the
// caller's data scope (else not found), the note says why (10 to 2000
// characters), an AI agent never keeps a decision, and the person who asked
// for a decision two people approved cannot keep it alone.
func (s *VulnerabilityService) KeepDecision(ctx context.Context, cmd KeepDecisionCommand) ([]string, error) {
	note := strings.TrimSpace(cmd.Note)
	if n := utf8.RuneCountInString(note); n < vulnerability.KeepDecisionNoteMin || n > vulnerability.KeepDecisionNoteMax {
		return nil, fmt.Errorf("%w: note must be %d to %d characters", shared.ErrValidation,
			vulnerability.KeepDecisionNoteMin, vulnerability.KeepDecisionNoteMax)
	}
	actor, err := shared.IDFromString(cmd.ActorID)
	if err != nil {
		return nil, fmt.Errorf("%w: a person keeps a decision", shared.ErrForbidden)
	}
	f, err := s.scopedFinding(ctx, cmd.TenantID, cmd.FindingID)
	if err != nil {
		return nil, err
	}
	if s.decisionKeep == nil {
		return nil, vulnerability.ErrNoOpenDecisionReview
	}
	ai, err := s.isAIAgent(ctx, f.TenantID(), actor)
	if err != nil {
		return nil, fmt.Errorf("check the actor: %w", err)
	}
	if ai {
		return nil, vulnerability.ErrKeepNotByAI
	}
	return s.decisionKeep.KeepDecision(ctx, vulnerability.KeepDecisionInput{
		TenantID: f.TenantID(), FindingID: f.ID(), ActorID: actor, ActorEmail: cmd.ActorEmail, Note: note,
	})
}

// scopedFinding loads a finding of the tenant in the caller's data scope.
func (s *VulnerabilityService) scopedFinding(ctx context.Context, tenantID, findingID string) (*vulnerability.Finding, error) {
	f, err := s.loadFinding(ctx, tenantID, findingID)
	if err != nil {
		return nil, err
	}
	if err := s.assertFindingScope(ctx, f); err != nil {
		return nil, err
	}
	return f, nil
}

// viewableFinding is scopedFinding for a read about the finding: it also
// answers the person the finding is assigned to (assertFindingViewable).
func (s *VulnerabilityService) viewableFinding(ctx context.Context, tenantID, findingID string) (*vulnerability.Finding, error) {
	f, err := s.loadFinding(ctx, tenantID, findingID)
	if err != nil {
		return nil, err
	}
	if err := s.assertFindingViewable(ctx, f.TenantID(), f); err != nil {
		return nil, err
	}
	return f, nil
}

func (s *VulnerabilityService) loadFinding(ctx context.Context, tenantID, findingID string) (*vulnerability.Finding, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	fid, err := shared.IDFromString(findingID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid finding id", shared.ErrValidation)
	}
	return s.findingRepo.GetByID(ctx, tid, fid)
}
