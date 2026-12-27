package integration

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A run of an agent on this server that its process left behind ends at its
// deadline, like a worker's run.
func TestAIRunsOfThisServerEndAtTheirDeadline(t *testing.T) {
	g := newCheckRig(t)
	repo := postgres.NewAIAnalysisRepository(&postgres.DB{DB: g.db})
	run := func(deadline time.Duration) *aianalysis.Run {
		at := time.Now().Add(deadline)
		r := &aianalysis.Run{ID: shared.NewID(), TenantID: g.tenant, UseCase: "triage", Kind: "verdict.legacy", SubjectType: aianalysis.SubjectFinding, SubjectID: shared.NewID(),
			Executor: aianalysis.ExecutorBuiltin, Status: aianalysis.RunRunning, DataClass: aianalysis.DataClassInternal, Trigger: aianalysis.TriggerOnDemand, DeadlineAt: &at, StartedAt: &at}
		require.NoError(t, repo.CreateRun(g.ctx, r))
		return r
	}
	late, live := run(-time.Minute), run(time.Hour)
	_, err := repo.SettleWorkerRuns(g.ctx, 1000)
	require.NoError(t, err)
	got, err := repo.GetRun(g.ctx, g.tenant, late.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"failed", aianalysis.ErrorTimeout}, []string{string(got.Status), got.ErrorCode})
	require.NotNil(t, got.CompletedAt)
	got, err = repo.GetRun(g.ctx, g.tenant, live.ID)
	require.NoError(t, err)
	require.Equal(t, aianalysis.RunRunning, got.Status)
}
