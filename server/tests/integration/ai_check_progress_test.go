package integration

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A model takes some of the asked questions; the others stand in line. Both
// numbers are told, and the findings at the model are named, eight at most.
func TestAICheck_AskedAndInLine(t *testing.T) {
	g := newEngineRig(t)
	found := g.findings(10)
	check := g.made(found...)
	g.start(check)
	g.step(check)
	require.Equal(t, 10, g.counts(check).InQueue)
	g.exec(`UPDATE ai_triage_results SET status = 'processing', started_at = now() - interval '1 minute'
		WHERE id IN (SELECT id FROM ai_triage_results WHERE tenant_id = $1 ORDER BY id LIMIT 9)`, g.tenant.String())

	c, err := g.checks.CountsFor(g.ctx, g.tenant, check, nil)
	require.NoError(t, err)
	require.Equal(t, []int{9, 1}, []int{c.Asking, c.InLine})
	now, err := g.checks.AskedNow(g.ctx, g.tenant, check, nil)
	require.NoError(t, err)
	require.Len(t, now, 8)
	for _, x := range now {
		require.NotEmpty(t, x.Title)
		require.False(t, x.Since.IsZero())
	}

	// A reader is told of the findings they may open, and of no other.
	nobody := &shared.DataScope{TenantID: g.tenant, UserID: shared.NewID()}
	c, err = g.checks.CountsFor(g.ctx, g.tenant, check, nobody)
	require.NoError(t, err)
	require.Zero(t, c.Asking+c.InLine)
	now, err = g.checks.AskedNow(g.ctx, g.tenant, check, nobody)
	require.NoError(t, err)
	require.Empty(t, now)
	now, err = g.checks.AskedNow(g.ctx, shared.NewID(), check, nil)
	require.NoError(t, err)
	require.Empty(t, now, "another organization")
}

// Where one finding of a large work stands.
func TestAICheck_FindingStands(t *testing.T) {
	g := newEngineRig(t)
	found := g.findings(2)
	f := found[0]
	at := func() aicheck.At {
		t.Helper()
		a, err := g.checks.AtIt(g.ctx, g.tenant, f, nil)
		require.NoError(t, err)
		return a
	}
	require.Equal(t, aicheck.At{}, at())
	check := g.made(found...)
	require.Equal(t, aicheck.At{}, at(), "not started")
	g.start(check)
	require.Equal(t, aicheck.At{State: aicheck.AtWaiting, Check: check}, at())
	g.step(check)
	require.Equal(t, aicheck.AtWaiting, at().State, "asked, and in line at the model")
	g.exec(`UPDATE ai_triage_results SET status = 'processing' WHERE tenant_id = $1`, g.tenant.String())
	require.Equal(t, aicheck.AtWorking, at().State)
	require.NotNil(t, at().Since)
	g.finish("")
	g.step(check)
	require.Equal(t, aicheck.At{}, at(), "it has its answer")

	other := g.findings(1)[0]
	second := g.made(other)
	g.start(second)
	g.change(second, func(c *aicheck.Check) error { return c.Hold(aicheck.HeldPerson) })
	a, err := g.checks.AtIt(g.ctx, g.tenant, other, nil)
	require.NoError(t, err)
	require.Equal(t, aicheck.At{State: aicheck.AtOnHold, Held: aicheck.HeldPerson, Check: second}, a)
	_, err = g.checks.AtIt(g.ctx, shared.NewID(), other, nil)
	require.ErrorIs(t, err, shared.ErrNotFound)
}

// Pauses are no working time, and the last answer is told.
func TestAICheck_SpeedLeavesOutPauses(t *testing.T) {
	g := newCheckRig(t)
	check := g.prepared(g.findings(30), nil)
	g.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, check.String())
	// 11 answers 3 seconds apart, 10 minutes of nothing, 9 more.
	g.exec(`UPDATE ai_check_questions q SET state = 'answered', outcome = 'answered',
		ended_at = now() - interval '30 minutes' + x.n * interval '3 seconds' + CASE WHEN x.n > 11 THEN interval '10 minutes' ELSE interval '0' END
		FROM (SELECT id, row_number() OVER (ORDER BY id) AS n FROM ai_check_questions WHERE check_id = $1) x WHERE q.id = x.id AND x.n <= 20`, check.String())
	s, err := g.checks.Speed(g.ctx, g.tenant, check, "")
	require.NoError(t, err)
	require.Equal(t, 1, s.Hour.Pauses)
	require.Equal(t, 603*time.Second, s.Hour.Paused)
	require.Equal(t, 20, s.PerMinute())
	require.WithinDuration(t, time.Now().Add(-19*time.Minute), s.LastAnswer, 5*time.Second)
}
