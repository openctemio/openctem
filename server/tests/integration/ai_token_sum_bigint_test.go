package integration

// Token budgets add prompt and completion tokens per row: the addition runs
// in bigint, so a row whose counts sit near the integer maximum (a provider
// that reports absurd usage) cannot make the budget read fail.

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
)

func TestAITriageTokenSum_RowAtIntegerMaximumDoesNotOverflow(t *testing.T) {
	r := newRTRig(t)
	f := r.finding(r.assetA, "new", nil)
	const intMax = 2147483647
	r.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, prompt_tokens, completion_tokens, created_at)
		VALUES ($1, $2, 'manual', 'completed', $3, $3, now())`, r.tenant.String(), f.String(), intMax)
	repo := postgres.NewAITriageRepository(&postgres.DB{DB: r.db})
	sum, err := repo.SumTokensByTenantThisMonth(context.Background(), r.tenant)
	require.NoError(t, err)
	assert.Equal(t, 2*intMax, sum)
}
