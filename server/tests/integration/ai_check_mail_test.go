package integration

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
)

// Which e-mails wait (R35): what needs a person, once for each event, and again
// after a failed try.
func TestAICheck_MailsDue(t *testing.T) {
	g := newCheckRig(t)
	now := time.Now()
	check := g.prepared(g.findings(3), nil)
	set := func(q string) { g.exec(`UPDATE ai_checks SET `+q+` WHERE id = $1`, check.String()) }
	due := func(at time.Time) (out []aicheck.Mail) {
		all, err := g.checks.MailsDue(g.ctx, at)
		require.NoError(t, err)
		for _, m := range all {
			if m.Tenant == g.tenant {
				out = append(out, m)
			}
		}
		return out
	}
	one := func(at time.Time) aicheck.Mail {
		t.Helper()
		all := due(at)
		require.Len(t, all, 1)
		require.Equal(t, check, all[0].Check)
		require.Equal(t, g.who, all[0].Person)
		return all[0]
	}
	send := func(at time.Time) {
		t.Helper()
		m := one(at)
		ok, err := g.checks.TakeMail(g.ctx, m, at)
		require.NoError(t, err)
		require.True(t, ok)
		ok, err = g.checks.TakeMail(g.ctx, m, at)
		require.NoError(t, err)
		require.False(t, ok, "a second worker")
		require.NoError(t, g.checks.CloseMail(g.ctx, m, true))
		require.Empty(t, due(at.Add(time.Hour)), "once")
	}
	require.Empty(t, due(now), "a check that is ready")

	// The trial waits to be judged; not while somebody judges.
	set(`state = 'review'`)
	g.exec(`UPDATE ai_check_questions SET in_trial = true, state = 'answered', outcome = 'answered', ended_at = now() - interval '6 minutes' WHERE check_id = $1`, check.String())
	g.exec(`UPDATE ai_check_findings SET in_trial = true, verdict = 'real', answered_at = now() WHERE check_id = $1`, check.String())
	require.Equal(t, aicheck.MailTrial, one(now).Event)
	require.Empty(t, due(now.Add(-3*time.Minute)), "five minutes first: the bell may do")
	g.exec(`INSERT INTO ai_check_judgements (check_id, finding_id, tenant_id, judgement) SELECT check_id, finding_id, tenant_id, 'real' FROM ai_check_findings WHERE check_id = $1 LIMIT 1`, check.String())
	require.Empty(t, due(now), "a person is at it")

	// Only reasons that wait for the person.
	set(`state = 'running', held = 'limit', held_since = now() - interval '6 minutes'`)
	m := one(now)
	require.Equal(t, aicheck.MailStill, m.Event)
	require.Equal(t, aicheck.HeldLimit, m.Why)
	for _, held := range []string{"person", "no_access", "model_away"} {
		set(`held = '` + held + `'`)
		require.Empty(t, due(now), held)
	}

	// A failed try is made again after a while, and not before.
	set(`held = 'provider'`)
	m = one(now)
	ok, err := g.checks.TakeMail(g.ctx, m, now)
	require.NoError(t, err)
	require.True(t, ok)
	require.Empty(t, due(now.Add(5*time.Minute)))
	send(now.Add(20 * time.Minute))
	// Standing still again is another event.
	set(`held_since = now() + interval '1 hour'`)
	send(now.Add(2 * time.Hour))

	// The month's budget: once a month.
	set(`held = 'budget', held_since = now() - interval '6 minutes'`)
	month := time.Date(now.Year()+1, 3, 10, 0, 0, 0, 0, time.UTC)
	require.Equal(t, aicheck.MailBudget, one(month).Event)
	send(month)
	require.Empty(t, due(month.AddDate(0, 0, 20)))
	set(`held_since = now() - interval '7 minutes'`)
	require.Empty(t, due(month.AddDate(0, 0, 20)), "continued and used up again in that month")
	require.Equal(t, aicheck.MailBudget, one(month.AddDate(0, 1, 0)).Event)

	// The model away: after two hours, at most once a day.
	set(`held = 'model_away', away_since = now() - interval '119 minutes'`)
	require.Empty(t, due(now))
	at := now.Add(2 * time.Minute)
	require.Equal(t, aicheck.MailAway, one(at).Event)
	send(at)
	set(`away_since = now() + interval '3 hours'`)
	require.Empty(t, due(now.Add(6*time.Hour)), "the next outage of the same day")
	require.Len(t, due(now.Add(25*time.Hour)), 1)

	set(`held = NULL, held_since = NULL, state = 'done', ended_at = now() - interval '6 minutes'`)
	require.Equal(t, aicheck.MailDone, one(now).Event)
	require.Empty(t, due(now.Add(4*24*time.Hour)), "too old to be news")
	set(`state = 'stopped'`)
	require.Empty(t, due(now), "a person stopped it")

	// Read in the bell already.
	set(`state = 'done'`)
	g.exec(`WITH n AS (INSERT INTO notifications (id, tenant_id, audience, audience_id, notification_type, title, severity, resource_type, resource_id)
		VALUES (gen_random_uuid(), $1, 'user', $2, 'system_alert', 't', 'info', 'ai_check', $3) RETURNING id)
		INSERT INTO notification_reads (notification_id, user_id) SELECT id, $2 FROM n`, g.tenant.String(), g.who.String(), check.String())
	require.Empty(t, due(now), "read in the product")
}

// An outage lasts until a question is answered; the tries in between do not
// start it again.
func TestAICheck_AwaySince(t *testing.T) {
	g := newCheckRig(t)
	check := g.prepared(g.findings(2), nil)
	g.exec(`UPDATE ai_checks SET state = 'running' WHERE id = $1`, check.String())
	away := func() string {
		return g.one(`SELECT COALESCE(away_since::text, '') FROM ai_checks WHERE id = $1`, check.String())
	}
	require.Empty(t, away())
	g.change(check, func(c *aicheck.Check) error { return c.Hold(aicheck.HeldAway) })
	first := away()
	require.NotEmpty(t, first)
	g.change(check, (*aicheck.Check).Continue)
	g.change(check, func(c *aicheck.Check) error { return c.Hold(aicheck.HeldAway) })
	require.Equal(t, first, away())
	g.change(check, (*aicheck.Check).Continue)
	require.Equal(t, 2, g.asked(check))
	g.finish("")
	g.settle(check, aicheck.Answered)
	require.Empty(t, away())
}
