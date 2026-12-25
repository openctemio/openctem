package integration

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// One list of what must be dismissed one by one, across the groups: only what
// waits, the most dangerous first, and only what the reader may open.
func TestAICheckGroups_OneByOne(t *testing.T) {
	g := newGroupRig(t)
	in := func(asset shared.ID, status, severity string) shared.ID {
		return g.findingIn(g.tenant, asset, status, severity, nil)
	}
	low, high, critical := in(g.assetA, "new", "low"), in(g.assetA, "new", "high"), in(g.assetA, "new", "critical")
	known, closed, blind := in(g.assetA, "new", "low"), in(g.assetA, "false_positive", "critical"), in(g.assetA, "new", "critical")
	elsewhere, isReal := in(g.assetB, "new", "critical"), in(g.assetA, "new", "critical")
	check := g.answered(aicheck.LikelyFalsePositive, same, low, high, critical, known, closed, blind, elsewhere, isReal)
	g.exec(`UPDATE findings SET is_in_kev = true WHERE id = $1`, known.String())
	g.exec(`UPDATE ai_check_findings SET in_trial = true WHERE finding_id = $1`, blind.String())
	g.exec(`UPDATE ai_check_findings SET verdict = 'real' WHERE finding_id = $1`, isReal.String())
	g.exec(`UPDATE ai_check_findings SET tool = 'other' WHERE finding_id = $1`, high.String())

	order := func(in []aicheck.Single) (out []shared.ID) {
		for _, x := range in {
			require.True(t, x.Waiting)
			require.NotEmpty(t, x.Group)
			require.Equal(t, aicheck.LikelyFalsePositive, x.Verdict)
			out = append(out, x.Finding)
		}
		return out
	}
	got, total, err := g.checks.OneByOne(g.ctx, g.tenant, check, g.who, nil, 100, 0)
	require.NoError(t, err)
	require.Equal(t, 4, total)
	all := order(got)
	require.Len(t, all, 4)
	require.Equal(t, known, all[0], "known exploited first")
	require.ElementsMatch(t, []shared.ID{critical, elsewhere}, all[1:3])
	require.Equal(t, high, all[3])
	require.NotEqual(t, got[0].Group, got[3].Group)

	page, total, err := g.checks.OneByOne(g.ctx, g.tenant, check, g.who, nil, 2, 2)
	require.NoError(t, err)
	require.Equal(t, 4, total)
	require.Equal(t, all[2:], order(page))
	none, total, err := g.checks.OneByOne(g.ctx, g.tenant, check, g.who, nil, 0, 0)
	require.NoError(t, err)
	require.Equal(t, 4, total, "the number alone")
	require.Empty(t, none)
	none, total, err = g.checks.OneByOne(g.ctx, g.tenant, check, g.who, &shared.DataScope{TenantID: g.tenant, UserID: shared.NewID()}, 100, 0)
	require.NoError(t, err)
	require.Zero(t, total)
	require.Empty(t, none)
}

// What the time left is measured by: the last hour, the trial, or the last
// check that ended on the same connection.
func TestAICheck_Speed(t *testing.T) {
	g := newCheckRig(t)
	earlier, check := g.prepared(g.findings(12), nil), g.prepared(g.findings(30), nil)
	g.exec(`UPDATE ai_checks SET state = 'done', ended_at = now() - interval '1 day', connection = 'one' WHERE id = $1`, earlier.String())
	g.exec(`UPDATE ai_check_questions q SET state = 'answered', outcome = 'answered', ended_at = now() - interval '1 day' + x.n * interval '10 seconds'
		FROM (SELECT id, row_number() OVER (ORDER BY id) AS n FROM ai_check_questions WHERE check_id = $1) x WHERE q.id = x.id`, earlier.String())
	s, err := g.checks.Speed(g.ctx, g.tenant, check, "one")
	require.NoError(t, err)
	require.Equal(t, 30, s.Left)
	require.Zero(t, s.Hour.N+s.Trial.N)
	left, basis := s.TimeLeft()
	require.Equal(t, "earlier_check", basis)
	require.EqualValues(t, 300, *left)
	for _, other := range []string{"two", ""} {
		s, err = g.checks.Speed(g.ctx, g.tenant, check, other)
		require.NoError(t, err)
		require.Zero(t, s.Earlier.N, "another connection says nothing")
	}

	g.exec(`UPDATE ai_checks SET state = 'trial' WHERE id = $1`, check.String())
	g.exec(`UPDATE ai_check_questions q SET in_trial = x.n <= 20, state = CASE WHEN x.n <= 15 THEN 'answered' ELSE 'waiting' END,
		outcome = CASE WHEN x.n <= 15 THEN 'answered' END, ended_at = CASE WHEN x.n <= 15 THEN now() - interval '3 hours' + x.n * interval '20 seconds' END
		FROM (SELECT id, row_number() OVER (ORDER BY id) AS n FROM ai_check_questions WHERE check_id = $1) x WHERE q.id = x.id`, check.String())
	s, err = g.checks.Speed(g.ctx, g.tenant, check, "one")
	require.NoError(t, err)
	require.Equal(t, 5, s.Left, "of the trial, where it stops")
	require.Zero(t, s.Hour.N)
	left, basis = s.TimeLeft()
	require.Equal(t, "trial", basis)
	require.EqualValues(t, 100, *left)

	g.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, check.String())
	g.exec(`UPDATE ai_check_questions SET ended_at = ended_at + interval '150 minutes' WHERE check_id = $1 AND ended_at IS NOT NULL`, check.String())
	s, err = g.checks.Speed(g.ctx, g.tenant, check, "one")
	require.NoError(t, err)
	require.Equal(t, 15, s.Left)
	_, basis = s.TimeLeft()
	require.Equal(t, "last_hour", basis)
	_, err = g.checks.Speed(g.ctx, shared.NewID(), check, "one")
	require.ErrorIs(t, err, shared.ErrNotFound)
}
