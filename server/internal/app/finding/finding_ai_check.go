package finding

import (
	"context"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type findingAICheckRepo interface {
	AIChecks(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]vulnerability.FindingAICheck, error)
}

// FindingAIChecks is what an AI last concluded about each of findings, which
// come from a read as the caller. Findings that stay with people have none.
func (s *VulnerabilityService) FindingAIChecks(ctx context.Context, tenantID string, findings []*vulnerability.Finding) (map[shared.ID]vulnerability.FindingAICheck, error) {
	repo, ok := s.findingRepo.(findingAICheckRepo)
	if !ok {
		return nil, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid tenant id", shared.ErrValidation)
	}
	ids := make([]shared.ID, 0, len(findings))
	for _, f := range findings {
		if f.TakesAIResult() {
			ids = append(ids, f.ID())
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	return repo.AIChecks(ctx, tid, ids)
}
