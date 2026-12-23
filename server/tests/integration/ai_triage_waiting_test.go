package integration

// What the recovery job ends: a run that started and stopped, and one that
// waited for a day. A run that waits is not stuck, also after it was put back.

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestAITriageRecovery_WaitingAndStuck(t *testing.T) {
	r := newRTRig(t)
	ctx := context.Background()
	f := r.finding(r.assetA, "new", nil)
	row := func(status, requested, started string) string {
		id := shared.NewID().String()
		r.exec(`INSERT INTO ai_triage_results (id, tenant_id, finding_id, triage_type, status, requested_at, started_at)
			VALUES ($1, $2, $3, 'manual', $4, now() - $5::interval, now() - NULLIF($6, '')::interval)`,
			id, r.tenant.String(), f.String(), status, requested, started)
		return id
	}
	row("pending", "23 hours", "")
	forgotten := row("pending", "25 hours", "")
	row("processing", "20 hours", "1 minute") // waited long, runs now
	dead := row("processing", "20 minutes", "20 minutes")
	row("completed", "30 hours", "30 hours")

	repo := postgres.NewAITriageRepository(&postgres.DB{DB: r.db})
	ids := func(rows []*aitriagedom.TriageResult, err error) (out []string) {
		require.NoError(t, err)
		for _, x := range rows {
			if x.TenantID() == r.tenant {
				out = append(out, x.ID().String())
			}
		}
		return out
	}
	require.Equal(t, []string{dead}, ids(repo.FindStuckJobs(ctx, 15*time.Minute, 1000)))
	require.Equal(t, []string{forgotten}, ids(repo.FindExpiredWaiting(ctx, 24*time.Hour, 1000)))
}
