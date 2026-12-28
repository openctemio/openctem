package integration

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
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
	none, total, err = g.checks.OneByOne(g.ctx, g.tenant, check, g.who, nil, 2, 4)
	require.NoError(t, err)
	require.Equal(t, 4, total, "behind the last page")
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

// Equal findings have one answer. While the one of the trial is not judged, the
// answer is held back at the others too: it is counted, but not told, and nobody
// decides about it. That ends with the judgement, or with the check.
func TestAICheck_EqualFindingsDoNotTellTheTrial(t *testing.T) {
	for name, end := range map[string]func(g *groupRig, check, finding shared.ID){
		"judged": func(g *groupRig, check, finding shared.ID) {
			_, err := g.checks.Judge(g.ctx, g.tenant, check, finding, g.who, aicheck.Real)
			require.NoError(g.t, err)
		},
		"stopped": func(g *groupRig, check, _ shared.ID) {
			g.exec(`UPDATE ai_checks SET state = 'stopped' WHERE id = $1`, check.String())
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := newGroupRig(t)
			f := g.lows(4) // 0 is in the trial, 1 and 2 are equal to it, 3 is not
			check := g.answered(aicheck.LikelyFalsePositive, same, f...)
			g.exec(`UPDATE ai_checks SET state = 'review' WHERE id = $1`, check.String())
			g.oneQuestion(check, f[:3]...)
			g.exec(`UPDATE ai_check_findings SET in_trial = true WHERE check_id = $1 AND finding_id = $2`, check.String(), f[0].String())
			for _, asked := range [][]shared.ID{f[:3], f[3:]} {
				run := g.answeredRun(asked[0])
				g.exec(`UPDATE ai_triage_results SET llm_model = 'model-a' WHERE id = $1`, run)
				g.exec(`INSERT INTO ai_triage_verdicts (run_id, tenant_id, verdict, reasons) VALUES ($1, $2, 'likely_false_positive', '[{"text":"one"},{"text":"two"}]')`, run, g.tenant.String())
				for _, finding := range asked {
					g.exec(`UPDATE ai_check_findings SET run_id = $3 WHERE check_id = $1 AND finding_id = $2`, check.String(), finding.String(), run)
				}
			}
			nobody := &shared.DataScope{TenantID: g.tenant, UserID: shared.NewID()}
			state := func(scope *shared.DataScope) (answered, told, held int) {
				c, err := g.checks.CountsFor(g.ctx, g.tenant, check, scope)
				require.NoError(t, err)
				require.Zero(t, c.Failed+c.Waiting+c.InQueue+c.LeftOut)
				return c.Answered, c.Verdicts[aicheck.LikelyFalsePositive], c.HeldBack
			}
			is := func(answered, told, held int) {
				t.Helper()
				a, b, c := state(nil)
				require.Equal(t, []int{answered, told, held}, []int{a, b, c})
				a, b, c = state(nobody)
				require.Equal(t, []int{0, 0, 0}, []int{a, b, c}, "a reader without the findings")
			}
			export := func() (told, held int) {
				n, err := g.checks.Export(g.ctx, g.tenant, check, g.who, nobody, func(e aicheck.Exported) error {
					require.Fail(t, "told a reader without the findings", e.Finding.String())
					return nil
				})
				require.NoError(t, err)
				require.Zero(t, n)
				_, err = g.checks.Export(g.ctx, g.tenant, check, g.who, nil, func(e aicheck.Exported) error {
					if e.HeldBack {
						held++
						require.Equal(t, aicheck.Exported{Finding: e.Finding, Title: e.Title, Location: e.Location, Severity: e.Severity, Status: e.Status,
							Kind: e.Kind, Tool: e.Tool, Name: e.Name, Parameter: e.Parameter, HeldBack: true}, e)
						return nil
					}
					require.Zero(t, held, "those that are held back come last")
					require.Equal(t, []string{"one\ntwo", "model-a"}, []string{e.Reasons, e.Model})
					told++
					return nil
				})
				require.NoError(t, err)
				return told, held
			}
			is(4, 1, 3)
			groups := g.groups(check, g.who)
			require.Len(t, groups, 1)
			require.Equal(t, 1, groups[0].Findings)
			told, held := export()
			require.Equal(t, []int{1, 3}, []int{told, held})
			_, err := g.results.Open(g.ctx, g.caller(g.who), check, f[1])
			require.ErrorIs(t, err, shared.ErrNotFound)
			_, total, err := g.checks.OneByOne(g.ctx, g.tenant, check, g.who, nil, 0, 0)
			require.NoError(t, err)
			require.Zero(t, total)

			// A decision about a set that names one that is held back is refused as a whole.
			set := aicheck.Decision{ID: shared.NewID(), Check: check, Group: groups[0], Token: "t", Choice: aicheck.ChoiceReal, Person: g.who, Findings: []shared.ID{f[1], f[3]}}
			require.ErrorIs(t, g.checks.Claim(g.ctx, g.tenant, set), aicheck.ErrSetChanged)
			require.Equal(t, "0 0", g.one(`SELECT concat_ws(' ', count(decision_id), (SELECT count(*) FROM ai_check_decisions WHERE check_id = $1)) FROM ai_check_findings WHERE check_id = $1`, check.String()))
			set.Findings = f[3:]
			require.NoError(t, g.checks.Claim(g.ctx, g.tenant, set))

			end(g, check, f[0])
			judged := 1
			if name == "stopped" { // the finding of the trial itself still waits for its judgement
				judged = 0
			}
			is(4, 3+judged, 1-judged)
			told, held = export()
			require.Equal(t, []int{3 + judged, 1 - judged}, []int{told, held})
			g.open(check, g.who, f[1])
		})
	}
}

// bigCheck makes a check with many answers, the first findings high and a trial
// of the very first ones.
func (g *groupRig) bigCheck(many, high, trial int) (check shared.ID, f []shared.ID) {
	g.t.Helper()
	ids := make([]string, 0, many)
	for range many {
		id := shared.NewID()
		f, ids = append(f, id), append(ids, id.String())
	}
	g.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, fingerprint, status)
		SELECT x.id, $1, $2, 'sca', 'rt-tool', 'rt finding', 'rt finding', CASE WHEN x.n <= $4 THEN 'high' ELSE 'low' END, x.id::text, 'new'
		FROM unnest($3::uuid[]) WITH ORDINALITY x(id, n)`, g.tenant.String(), g.assetA.String(), pq.Array(ids), high)
	check = shared.NewID()
	_, err := g.checks.Create(g.ctx, aicheck.New{ID: check, Tenant: g.tenant, Person: g.who, Prepare: true, LimitTokens: 1_000_000}, f)
	require.NoError(g.t, err)
	g.exec(`UPDATE ai_check_findings SET tool = 'rt-tool', check_name = 'c', verdict = 'likely_false_positive', reason_key = 'same', answered_at = now(),
		in_trial = finding_id = ANY($2::uuid[]) WHERE check_id = $1`, check.String(), pq.Array(ids[:trial]))
	g.exec(`UPDATE ai_checks SET state = 'review' WHERE id = $1`, check.String())
	return check, f
}

// rowsRead gives the checks over a session of their own, and a function that tells
// how many rows of a table a read took from it.
func (g *groupRig) rowsRead() (*postgres.AIChecks, func(table string, read func()) int) {
	g.t.Helper()
	db, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))
	require.NoError(g.t, err)
	g.t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	return postgres.NewAIChecks(&postgres.DB{DB: db}), func(table string, read func()) int {
		g.t.Helper()
		now := func() (n int) {
			_, err := db.ExecContext(g.ctx, `SELECT pg_stat_force_next_flush()`)
			require.NoError(g.t, err)
			require.NoError(g.t, db.QueryRowContext(g.ctx, `SELECT COALESCE(seq_tup_read, 0) + COALESCE(idx_tup_fetch, 0) FROM pg_stat_user_tables WHERE relname = $1`, table).Scan(&n))
			return n
		}
		// The sessions of the test tell what they have read when they end.
		g.db.SetMaxIdleConns(0)
		before, same := now(), 0
		for range 100 {
			time.Sleep(50 * time.Millisecond)
			if n := now(); n != before {
				before, same = n, 0
			} else if same++; same == 6 {
				break
			}
		}
		require.Equal(g.t, 6, same, "somebody else reads all the time")
		read()
		return now() - before
	}
}

// The first check of a new organization: the statistics of the database do not
// know its findings, and yet each answer reads its own finding and no other.
func TestAICheck_NewOrganizationReadsEachFindingOnce(t *testing.T) {
	newGroupRig(t).bigCheck(500, 50, 5)
	g := newGroupRig(t)
	// Only the owner of the tables may.
	_, err := testdb.OpenMigrator(t).ExecContext(g.ctx, `ANALYZE findings, ai_check_findings, ai_check_judgements, ai_checks`)
	require.NoError(t, err)
	const many, high = 2000, 200
	check, _ := g.bigCheck(many, high, 0)
	store, rows := g.rowsRead()
	for name, read := range map[string]func() error{
		"the page of the check": func() error {
			_, n, err := store.OneByOne(g.ctx, g.tenant, check, g.who, nil, 0, 0)
			require.Equal(t, high, n)
			return err
		},
		"one by one": func() error { _, _, err := store.OneByOne(g.ctx, g.tenant, check, g.who, nil, 50, 0); return err },
		"list":       func() error { _, err := store.Groups(g.ctx, g.tenant, check, g.who, nil, "", "", 50, 0); return err },
		"totals":     func() error { _, err := store.CountsFor(g.ctx, g.tenant, check, nil); return err },
		"worker":     func() error { _, err := store.GroupsWaiting(g.ctx, g.tenant, check); return err },
		"export": func() error {
			n, err := store.Export(g.ctx, g.tenant, check, g.who, nil, func(aicheck.Exported) error { return nil })
			require.Equal(t, many, n)
			return err
		},
	} {
		// One pass, and for one by one the 50 of its page once more: never a second pass.
		require.Less(t, rows("findings", func() { require.NoError(t, read()) }), 2*many, name)
	}
}

// A judgement says whether its person can have seen an answer of the AI about the
// finding before.
func TestAICheck_JudgedBlind(t *testing.T) {
	g := newGroupRig(t)
	f := g.lows(8)
	earlier := g.answered(aicheck.Real, same, f[2], f[3])
	g.exec(`UPDATE ai_check_findings SET in_trial = true WHERE check_id = $1 AND finding_id = $2`, earlier.String(), f[3].String()) // not judged there
	check := g.answered(aicheck.LikelyFalsePositive, same, f...)
	g.exec(`UPDATE ai_check_findings SET in_trial = (finding_id <> $2) WHERE check_id = $1`, check.String(), f[7].String())
	g.oneQuestion(check, f[4], f[5])
	g.oneQuestion(check, f[6], f[7]) // 7 is outside the trial, and shown because the check has ended
	run := func(finding shared.ID, status string, lane int) {
		g.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane) VALUES ($1, $2, 'manual', $3, $4)`, g.tenant.String(), finding.String(), status, lane)
	}
	run(f[0], "completed", 4) // the check's own run is not on the finding's page
	run(f[0], "failed", 1)
	run(f[1], "completed", 1)
	for i, want := range []string{"true", "false", "false", "true", "true", "false", "false"} {
		_, err := g.checks.Judge(g.ctx, g.tenant, check, f[i], g.who, aicheck.Real)
		require.NoError(t, err)
		require.Equal(t, want, g.one(`SELECT COALESCE(blind::text, 'null') FROM ai_check_judgements WHERE check_id = $1 AND finding_id = $2`, check.String(), f[i].String()), "finding %d", i)
	}
}

// oneQuestion makes these findings of a check equal for the model.
func (g *groupRig) oneQuestion(check shared.ID, findings ...shared.ID) {
	g.t.Helper()
	q := shared.NewID().String()
	g.exec(`INSERT INTO ai_check_questions (id, check_id, tenant_id, key, place, state) VALUES ($1, $2, $3, $4, 1, 'answered')`, q, check.String(), g.tenant.String(), q)
	for _, f := range findings {
		g.exec(`UPDATE ai_check_findings SET question_id = $3 WHERE check_id = $1 AND finding_id = $2`, check.String(), f.String(), q)
	}
}
