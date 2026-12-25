package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// isBudgetOfNobody: the organization is not there.
func isBudgetOfNobody(err error) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "23503"
}

// SetLimit implements aitriage.BudgetRepository.
func (r *AITriageBudgetRepository) SetLimit(ctx context.Context, tenantID shared.ID, tokens *int64, by shared.ID) error {
	var err error
	if tokens == nil {
		_, err = r.db.ExecContext(ctx, `DELETE FROM ai_budget_limits WHERE tenant_id = $1`, tenantID.String())
	} else {
		_, err = r.db.ExecContext(ctx, `
			INSERT INTO ai_budget_limits (tenant_id, monthly_tokens, set_by) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id) DO UPDATE SET monthly_tokens = EXCLUDED.monthly_tokens, set_by = EXCLUDED.set_by, set_at = now()`,
			tenantID.String(), *tokens, by.String())
	}
	if isBudgetOfNobody(err) {
		return shared.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("budget limit: %w", err)
	}
	return nil
}
