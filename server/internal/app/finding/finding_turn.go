package finding

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// findingTurnRepo reads what the turn needs beside the findings' own rows.
type findingTurnRepo interface {
	TurnSignals(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingTurnSignals, error)
}

// FindingTurns says whose turn each of findings is: one statement for the
// whole page. findings come from a read as the caller; nothing here widens
// what they see. When the read fails there is no answer rather than a wrong
// one.
func (s *VulnerabilityService) FindingTurns(ctx context.Context, tenantID string, findings []*vulnerability.Finding) (map[shared.ID]vulnerability.FindingTurn, error) {
	repo, ok := s.findingRepo.(findingTurnRepo)
	if !ok || len(findings) == 0 {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	ids := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.ID())
	}
	signals, err := repo.TurnSignals(ctx, tid, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]vulnerability.FindingTurn, len(findings))
	for _, f := range findings {
		out[f.ID()] = f.Turn(signals[f.ID()])
	}
	return out, nil
}
