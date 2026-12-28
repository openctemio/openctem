package integration

// Which settings an AI answer used, on a real database
// (docs/specs/ai-answer-settings.md).

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func madeWith(model string) aitriagedom.Settings {
	return aitriagedom.Settings{Product: "v1", Provider: "p", Model: model, Ceiling: "internal", Masked: []string{"hosts", "secrets"}}
}

// sent asks for a person and ends the run as the service does: what is sent is
// kept first.
func (g *answersRig) sent(who, finding shared.ID, model string) shared.ID {
	g.t.Helper()
	q, err := g.ask(who, aitriagedom.LanePress, finding)
	require.NoError(g.t, err)
	g.exec(`UPDATE ai_triage_results SET status = 'processing' WHERE id = $1`, q[0].Run.String())
	require.NoError(g.t, g.a.KeepSent(g.ctx, g.tenant, q[0].Run, madeWith(model)))
	g.exec(`UPDATE ai_triage_results SET status = 'completed', completed_at = now(), severity_assessment = 'high' WHERE id = $1`, q[0].Run.String())
	return q[0].Run
}

func (g *answersRig) named(name string) shared.ID {
	g.t.Helper()
	id := g.person()
	g.exec(`UPDATE users SET name = $2 WHERE id = $1`, id.String(), name)
	return id
}

// giver is who a run was done for, as the history of a finding shows it.
func (g *answersRig) giver(run shared.ID) *aitriagedom.Giver {
	g.t.Helper()
	got, err := g.a.Givers(g.ctx, g.tenant, []shared.ID{run})
	require.NoError(g.t, err)
	if one, ok := got[run]; ok {
		return &one
	}
	return nil
}

func TestAnswerSettings_Kept(t *testing.T) {
	g := newAnswersRig(t)
	repo := postgres.NewAITriageRepository(&postgres.DB{DB: g.db})
	lan, minh, f := g.named("Lan"), g.named("Minh"), g.findings(1)[0]
	_, err := g.ask(lan, aitriagedom.LanePress, f)
	require.NoError(t, err)
	run := g.sent(minh, f, "m1") // joins the run of Lan
	want := &aitriagedom.Giver{Person: lan, Name: "Lan"}
	require.Equal(t, want, g.state(f).GivenBy)
	require.Equal(t, want, g.giver(run))
	r, err := repo.GetByID(g.ctx, g.tenant, run)
	require.NoError(t, err)
	with := madeWith("m1")
	require.Equal(t, &with, r.Settings())

	// It stays when the row is written afterwards.
	require.NoError(t, repo.Update(g.ctx, r))
	r, err = repo.GetByID(g.ctx, g.tenant, run)
	require.NoError(t, err)
	require.Equal(t, &with, r.Settings())

	// A later answer for Minh leaves the first as it was.
	second := g.sent(minh, f, "m2")
	require.Equal(t, "Minh", g.giver(second).Name)
	require.Equal(t, want, g.giver(run))

	// Another organization: neither written nor read.
	require.ErrorIs(t, g.a.KeepSent(g.ctx, g.other, run, madeWith("m9")), shared.ErrNotFound)
	none, err := g.a.Givers(g.ctx, g.other, []shared.ID{run})
	require.NoError(t, err)
	require.Empty(t, none)
}

// A worker whose claim ended records nothing, so it sends nothing.
func TestAnswerSettings_OnlyTheClaim(t *testing.T) {
	g := newAnswersRig(t)
	q, err := g.ask(g.named("Lan"), aitriagedom.LanePress, g.findings(1)[0])
	require.NoError(t, err)
	run := q[0].Run
	g.exec(`UPDATE ai_triage_results SET status = 'processing', claims = 2 WHERE id = $1`, run.String())
	claim := func(n int) error {
		return g.a.KeepSent(aitriagedom.WithClaim(g.ctx, aitriagedom.ClaimedRun{Run: run, Tenant: g.tenant, Claim: n}), g.tenant, run, madeWith("m1"))
	}
	require.ErrorIs(t, claim(1), shared.ErrNotFound)
	require.NoError(t, claim(2))
}

func TestAnswerSettings_NameOutlivesAccount(t *testing.T) {
	g := newAnswersRig(t)
	lan, minh, f := g.named("Lan"), g.named("Minh"), g.findings(1)[0]
	_, err := g.ask(lan, aitriagedom.LanePress, f)
	require.NoError(t, err)
	run := g.sent(minh, f, "m1")
	g.exec(`DELETE FROM users WHERE id = $1`, lan.String())
	// Not Minh, who asked too: Lan was the one it was done for.
	require.Equal(t, &aitriagedom.Giver{Name: "Lan"}, g.state(f).GivenBy)
	require.Equal(t, &aitriagedom.Giver{Name: "Lan"}, g.giver(run))
}

func TestAnswerSettings_ErasedPerson(t *testing.T) {
	g := newAnswersRig(t)
	db := &postgres.DB{DB: g.db}
	for way, erase := range map[string]func(shared.ID) error{
		"by the organization": func(who shared.ID) error {
			g.exec(`INSERT INTO tenant_members (tenant_id, user_id, role, status, offboarded_at) VALUES ($1, $2, 'member', 'offboarded', now())
				ON CONFLICT (user_id, tenant_id) DO UPDATE SET status = 'offboarded', offboarded_at = now()`, g.tenant.String(), who.String())
			return postgres.NewMemberLifecycleRepository(db).ErasePersonalData(g.ctx, g.tenant, who, "Erased user")
		},
		"own account": func(who shared.ID) error {
			g.exec(`INSERT INTO account_deletions (user_id, erase_after, claimed_at) VALUES ($1, now(), now())`, who.String())
			return postgres.NewAccountDeletionRepository(db).EraseAccount(g.ctx, who, "Erased user")
		},
	} {
		t.Run(way, func(t *testing.T) {
			who, stays, f := g.named("Minh"), g.named("Lan"), g.findings(2)
			erased, kept := g.sent(who, f[0], "m1"), g.sent(stays, f[1], "m1")
			require.NoError(t, erase(who))
			require.Equal(t, "Erased user", g.giver(erased).Name)
			require.Equal(t, "Lan", g.giver(kept).Name)
			require.Equal(t, "0", g.one(`SELECT count(*) FROM ai_triage_results r WHERE r.id = $1 AND to_jsonb(r)::text LIKE '%Minh%'`, erased.String()))
		})
	}
}

// An erasure that runs at the same time wins: the old name is not written after it.
func TestAnswerSettings_ErasedWhileSending(t *testing.T) {
	g := newAnswersRig(t)
	who := g.named("Minh")
	q, err := g.ask(who, aitriagedom.LanePress, g.findings(1)[0])
	require.NoError(t, err)
	tx, err := g.db.BeginTx(g.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(g.ctx, `UPDATE users SET name = 'Erased user', email = $2 WHERE id = $1`, who.String(), postgres.ErasedEmail(who))
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- g.a.KeepSent(g.ctx, g.tenant, q[0].Run, madeWith("m1")) }()
	select {
	case <-done:
		t.Fatal("written without waiting for the erasure")
	case <-time.After(300 * time.Millisecond):
	}
	require.NoError(t, tx.Commit())
	require.NoError(t, <-done)
	require.Equal(t, "Erased user", g.one(`SELECT giver_name FROM ai_triage_results WHERE id = $1`, q[0].Run.String()))
}

func TestAnswerSettings_OlderAnswer(t *testing.T) {
	g := newAnswersRig(t)
	lan, f := g.named("Lan"), g.findings(1)[0]
	run := g.asked(lan, f, aitriagedom.LanePress, "real", "high")
	want := &aitriagedom.Giver{Person: lan, Name: "Lan"}
	require.Equal(t, want, g.state(f).GivenBy)
	require.Equal(t, want, g.giver(run))
	r, err := postgres.NewAITriageRepository(&postgres.DB{DB: g.db}).GetByID(g.ctx, g.tenant, run)
	require.NoError(t, err)
	require.Nil(t, r.Settings())
}

// A run nobody pressed for has no person, also when an automation asked for it,
// and its settings are kept all the same.
func TestAnswerSettings_NobodyAsked(t *testing.T) {
	g := newAnswersRig(t)
	owner, f := g.named("Lan"), g.findings(2)
	for i, responsible := range []shared.ID{{}, owner} {
		run, err := g.q.AskAutomatic(g.ctx, g.tenant, f[i], g.conn, 0, responsible, "")
		require.NoError(t, err)
		require.NoError(t, g.a.KeepSent(g.ctx, g.tenant, run, madeWith("m1")))
		require.Nil(t, g.giver(run))
		require.Equal(t, "true", g.one(`SELECT (jsonb_exists(metadata, 'settings') AND giver_name IS NULL)::text FROM ai_triage_results WHERE id = $1`, run.String()))
	}
}

// Which automation asked is read from the run; one that is gone, or that another
// organization has, gives no name.
func TestAnswerSettings_Automatic(t *testing.T) {
	g := newAnswersRig(t)
	owner, f := g.named("Lan"), g.findings(4)
	rule := func(tenant shared.ID) shared.ID {
		id := shared.NewID()
		g.exec(`INSERT INTO automations (id, tenant_id, name) VALUES ($1, $2, 'Triage new')`, id.String(), tenant.String())
		return id
	}
	ask := func(finding shared.ID, cause string) shared.ID {
		run, err := g.q.AskAutomatic(g.ctx, g.tenant, finding, g.conn, 0, owner, cause)
		require.NoError(t, err)
		return run
	}
	by := func(id shared.ID) string { return `{"automation_cause": {"workflow_id": "` + id.String() + `"}}` }
	mine, foreign := rule(g.tenant), rule(g.other)
	named, stranger, unreadable := ask(f[0], by(mine)), ask(f[1], by(foreign)), ask(f[2], "{}")
	pressed := g.asked(owner, f[3], aitriagedom.LanePress, "real", "high")
	runs := []shared.ID{named, stranger, unreadable, pressed}
	got, err := g.a.Automatic(g.ctx, g.tenant, runs)
	require.NoError(t, err)
	require.Equal(t, map[shared.ID]aitriagedom.AskingRule{named: {ID: mine, Name: "Triage new"}, stranger: {}, unreadable: {}}, got)

	got, err = g.a.Automatic(g.ctx, g.other, runs)
	require.NoError(t, err)
	require.Empty(t, got)

	g.exec(`DELETE FROM automations WHERE id = $1`, mine.String())
	got, err = g.a.Automatic(g.ctx, g.tenant, runs[:1])
	require.NoError(t, err)
	require.Equal(t, map[shared.ID]aitriagedom.AskingRule{named: {}}, got)
}

func TestMigration_AIAnswerSettings(t *testing.T) {
	g := newAnswersRig(t)
	owner := testdb.OpenMigrator(t)
	tx, err := owner.BeginTx(g.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, way := range []string{"down", "up", "up"} {
		files, err := filepath.Glob("../../migrations/*_ai_answer_giver." + way + ".sql")
		require.NoError(t, err)
		require.Len(t, files, 1)
		statements, err := os.ReadFile(files[0])
		require.NoError(t, err)
		_, err = tx.ExecContext(g.ctx, string(statements))
		require.NoError(t, err)
		var columns int
		require.NoError(t, tx.QueryRowContext(g.ctx, `SELECT count(*) FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'ai_triage_results' AND column_name IN ('giver_id', 'giver_name')`).Scan(&columns))
		require.Equal(t, map[string]int{"down": 0, "up": 2}[way], columns)
	}
}
