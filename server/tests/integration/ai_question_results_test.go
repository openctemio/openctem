package integration

// What becomes of the questions people ask the AI, on a real database
// (docs/specs/ai-question-results.md).

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type answersRig struct {
	*queueRig
	a *postgres.AIAnswers
}

func newAnswersRig(t *testing.T) *answersRig {
	g := newQueueRig(t)
	return &answersRig{queueRig: g, a: postgres.NewAIAnswers(&postgres.DB{DB: g.db})}
}

// asked asks and ends the run with an answer; verdict "" is an older result.
func (g *answersRig) asked(who, finding shared.ID, lane aitriagedom.Lane, verdict, severity string) shared.ID {
	g.t.Helper()
	q, err := g.ask(who, lane, finding)
	require.NoError(g.t, err)
	meta := `{"input_hash":"h1"}`
	if verdict != "" {
		meta = `{"input_hash":"h1","answer":"{\"verdict\":\"` + verdict + `\",\"why\":\"\"}"}`
	}
	g.exec(`UPDATE ai_triage_results SET status = 'completed', completed_at = now(), severity_assessment = $2, metadata = $3, prompt_tokens = 5 WHERE id = $1`,
		q[0].Run.String(), severity, meta)
	return q[0].Run
}

func (g *answersRig) failed(run shared.ID, tokens int) {
	g.t.Helper()
	g.exec(`UPDATE ai_triage_results SET status = 'failed', completed_at = now(), error_message = 'provider_timeout', prompt_tokens = $2 WHERE id = $1`, run.String(), tokens)
}

func (g *answersRig) list(ctx context.Context, tenant, who shared.ID, scope *shared.DataScope, group string) (map[shared.ID]aitriagedom.Question, aitriagedom.QuestionCounts) {
	g.t.Helper()
	list, c, err := g.a.Questions(ctx, tenant, who, scope, aitriagedom.QuestionFilter{Since: time.Now().AddDate(0, 0, -30), Group: group, Limit: 100})
	require.NoError(g.t, err)
	out := map[shared.ID]aitriagedom.Question{}
	for _, q := range list {
		out[q.Finding] = q
	}
	require.Len(g.t, out, len(list), "one entry a finding")
	return out, c
}

func (g *answersRig) state(finding shared.ID) aitriagedom.Answer {
	g.t.Helper()
	a, err := g.a.AnswerOf(g.ctx, g.tenant, finding)
	require.NoError(g.t, err)
	return *a
}

// One map: the list and the finding say the same for every state.
func TestAIQuestions_States(t *testing.T) {
	g := newAnswersRig(t)
	who := g.person()
	f := g.findings(18) // severity high
	const isReal, unlikely = "real", "likely_false_positive"
	want := map[shared.ID]aitriagedom.AnswerState{}
	is := func(i int, s aitriagedom.AnswerState) { want[f[i]] = s }
	set := func(i int, sql string) { g.exec(`UPDATE findings SET `+sql+` WHERE id = $1`, f[i].String()) }

	_, err := g.ask(who, aitriagedom.LanePress, f[0], f[1], f[2], f[3])
	require.NoError(t, err)
	is(0, aitriagedom.StateWaiting)
	g.exec(`UPDATE ai_triage_results SET wait_reason = 'provider_away' WHERE finding_id = $1`, f[1].String())
	is(1, aitriagedom.StateOnHold)
	g.exec(`UPDATE ai_triage_results SET status = 'processing' WHERE finding_id = $1`, f[2].String())
	is(2, aitriagedom.StateWorking)
	g.exec(`UPDATE ai_triage_results SET status = 'failed', error_message = 'Dial tcp 192.0.2.1' WHERE finding_id = $1`, f[3].String())
	is(3, aitriagedom.StateNoAnswer)
	g.asked(who, f[4], aitriagedom.LanePress, isReal, "high")
	is(4, aitriagedom.StateAgrees)
	g.asked(who, f[5], aitriagedom.LanePress, isReal, "low")
	is(5, aitriagedom.StateDiffersScanner)
	g.asked(who, f[6], aitriagedom.LanePress, unlikely, "high")
	is(6, aitriagedom.StateDiffersScanner)
	g.asked(who, f[7], aitriagedom.LanePress, "cannot_tell", "low")
	is(7, aitriagedom.StateCannotTell)
	g.asked(who, f[8], aitriagedom.LanePress, "", "low")
	is(8, aitriagedom.StateOlder)
	set(9, `source_severity = severity, severity_override_reason = 'seen', severity_overridden_at = now() - interval '1 day'`)
	g.asked(who, f[9], aitriagedom.LanePress, isReal, "low")
	is(9, aitriagedom.StateDiffersPerson)
	g.asked(who, f[10], aitriagedom.LanePress, isReal, "low") // decided after the answer
	set(10, `source_severity = severity, severity_override_reason = 'seen', severity_overridden_at = now()`)
	is(10, aitriagedom.StateAgrees)
	set(11, `status = 'false_positive', resolved_at = now() - interval '1 day'`)
	g.asked(who, f[11], aitriagedom.LanePress, isReal, "high")
	is(11, aitriagedom.StateDiffersPerson)
	g.asked(who, f[12], aitriagedom.LanePress, isReal, "high") // decided after the answer
	set(12, `status = 'false_positive', resolved_at = now()`)
	is(12, aitriagedom.StateClosed)
	g.asked(who, f[13], aitriagedom.LanePress, unlikely, "high")
	set(13, `status = 'resolved', resolved_at = now()`)
	is(13, aitriagedom.StateClosed)
	g.asked(who, f[14], aitriagedom.LanePress, unlikely, "high")
	g.exec(`INSERT INTO finding_status_approvals (tenant_id, finding_id, requested_status, requested_by) VALUES ($1, $2, 'false_positive', $3)`,
		g.tenant.String(), f[14].String(), who.String())
	is(14, aitriagedom.StateWaitsApproval)
	run := g.asked(who, f[15], aitriagedom.LanePress, isReal, "low")
	_, _, err = g.a.KeepLook(g.ctx, g.tenant, f[15], run, who)
	require.NoError(t, err)
	is(15, aitriagedom.StateLooked)
	g.asked(who, f[16], aitriagedom.LanePress, isReal, "low") // a later try fails: the answer stands
	q, err := g.ask(who, aitriagedom.LanePress, f[16])
	require.NoError(t, err)
	g.failed(q[0].Run, 0)
	is(16, aitriagedom.StateDiffersScanner)
	run = g.asked(who, f[17], aitriagedom.LanePress, isReal, "low") // a newer answer needs a new look
	_, _, err = g.a.KeepLook(g.ctx, g.tenant, f[17], run, who)
	require.NoError(t, err)
	g.asked(g.person(), f[17], aitriagedom.LanePress, isReal, "low")
	is(17, aitriagedom.StateDiffersScanner)

	list, counts := g.list(g.ctx, g.tenant, who, nil, "")
	require.Len(t, list, len(f))
	require.Contains(t, list[f[6]].Written, unlikely, "the row says what was answered")
	require.Empty(t, list[f[2]].Written, "nothing of an earlier answer while it works")
	n := aitriagedom.QuestionCounts{}
	for id, s := range want {
		require.Equal(t, s, list[id].State, "list, finding %d", slices.Index(f, id))
		one := g.state(id)
		require.Equal(t, s, one.State, "finding %d", slices.Index(f, id))
		require.Equal(t, one.NeedsLook, list[id].NeedsLook)
		require.Equal(t, one.Run, list[id].Run)
		switch s {
		case aitriagedom.StateDiffersPerson, aitriagedom.StateDiffersScanner:
			n.NeedsLook++
		case aitriagedom.StateWaiting, aitriagedom.StateOnHold, aitriagedom.StateWorking:
			n.Working++
		default:
			n.Finished++
		}
	}
	require.Equal(t, n, counts)
	require.Equal(t, "internal_error", list[f[3]].Failure, "a raw error text is never told")
	require.Equal(t, "provider_timeout", list[f[16]].Failure)
	require.Equal(t, "low", list[f[5]].Suggested)
	require.Equal(t, who, list[f[15]].Look.Person)
	require.Nil(t, list[f[17]].Look)

	for _, group := range aitriagedom.QuestionGroups() {
		some, c := g.list(g.ctx, g.tenant, who, nil, group)
		require.Equal(t, n, c)
		require.Len(t, some, n.Of(group))
	}
	since := time.Now().AddDate(0, 0, -30)
	first, _, err := g.a.Questions(g.ctx, g.tenant, who, nil, aitriagedom.QuestionFilter{Since: since, Limit: 2})
	require.NoError(t, err)
	require.True(t, first[0].NeedsLook)
	beyond, c, err := g.a.Questions(g.ctx, g.tenant, who, nil, aitriagedom.QuestionFilter{Since: since, Limit: 20, Offset: 500})
	require.NoError(t, err)
	require.Empty(t, beyond)
	require.Equal(t, n, c, "the numbers are there without rows")
}

// A question is there only while the person may open its finding, in the rows and
// in the numbers.
func TestAIQuestions_OnlyWhatMayBeOpened(t *testing.T) {
	g := newAnswersRig(t)
	who, colleague := g.person(), g.person()
	mine, elsewhere, hidden, pentest := g.finding(g.assetA, "new", nil), g.finding(g.assetB, "new", nil), g.finding(g.assetA, "new", nil), g.finding(g.assetA, "confirmed", nil)
	for _, f := range []shared.ID{mine, elsewhere, hidden, pentest} {
		g.asked(who, f, aitriagedom.LanePress, "real", "low")
	}
	campaign := shared.NewID()
	g.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, campaign.String(), g.tenant.String())
	g.exec(`UPDATE findings SET source = 'pentest', pentest_campaign_id = $2 WHERE id = $1`, pentest.String(), campaign.String())
	g.exec(`UPDATE findings SET asset_out_of_scope = true WHERE id = $1`, hidden.String())
	viewer := shared.WithFindingViewer(g.ctx, shared.FindingViewer{UserID: who})
	scope := &shared.DataScope{UserID: who, TenantID: g.tenant}
	see := func(want ...shared.ID) {
		t.Helper()
		list, c := g.list(viewer, g.tenant, who, scope, "")
		require.Equal(t, aitriagedom.QuestionCounts{NeedsLook: len(want)}, c)
		require.Len(t, list, len(want))
		for _, f := range want {
			require.Contains(t, list, f)
		}
	}
	see()
	g.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, who.String(), g.tenant.String(), g.assetA.String())
	see(mine)
	g.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'lead')`, g.tenant.String(), campaign.String(), who.String())
	see(mine, pentest)
	g.exec(`DELETE FROM pentest_campaign_members WHERE campaign_id = $1`, campaign.String())
	see(mine)
	g.exec(`DELETE FROM user_accessible_assets WHERE user_id = $1`, who.String())
	see()

	none, c := g.list(g.ctx, g.tenant, colleague, nil, "")
	require.Empty(t, none, "somebody else's questions")
	require.Zero(t, c)
	none, c = g.list(g.ctx, g.other, who, nil, "")
	require.Empty(t, none, "another organization")
	require.Zero(t, c)
	_, err := g.a.AnswerOf(g.ctx, g.other, mine)
	require.ErrorIs(t, err, shared.ErrNotFound)
	one := g.state(hidden)
	require.True(t, one.Hidden)
	list, _, err := g.a.Questions(g.ctx, g.tenant, who, nil, aitriagedom.QuestionFilter{Since: time.Now().Add(time.Hour), Limit: 10})
	require.NoError(t, err)
	require.Empty(t, list, "older than the list goes back")
}

// The answers of an AI check are not in any of this: a person may not have judged
// the finding yet.
func TestAIQuestions_NothingOfAnUnjudgedTrial(t *testing.T) {
	g := newAnswersRig(t)
	who, f := g.person(), g.findings(2)
	trial := g.asked(who, f[0], aitriagedom.LaneCheck, "likely_false_positive", "low")
	list, c := g.list(g.ctx, g.tenant, who, nil, "")
	require.Empty(t, list)
	require.Zero(t, c)
	_, err := g.a.AnswerOf(g.ctx, g.tenant, f[0])
	require.ErrorIs(t, err, shared.ErrNotFound)
	_, _, err = g.a.KeepLook(g.ctx, g.tenant, f[0], trial, who)
	require.ErrorIs(t, err, shared.ErrNotFound)
	people, err := g.a.Askers(g.ctx, g.tenant, trial)
	require.NoError(t, err)
	require.Empty(t, people, "nobody is told")

	// Next to an answer of their own it changes nothing.
	g.asked(who, f[1], aitriagedom.LanePress, "real", "high")
	g.asked(who, f[1], aitriagedom.LaneCheck, "likely_false_positive", "low")
	require.Equal(t, aitriagedom.StateAgrees, g.state(f[1]).State)
}

// The first look counts for everybody, and stays when the person goes. It changes
// neither the severity nor the status.
func TestAIQuestions_Look(t *testing.T) {
	g := newAnswersRig(t)
	a, b, f := g.person(), g.person(), g.findings(2)
	run := g.asked(a, f[0], aitriagedom.LanePress, "real", "low")
	finding := func() string {
		return g.one(`SELECT row_to_json(x)::text FROM findings x WHERE id = $1`, f[0].String())
	}
	before := finding()
	look, first, err := g.a.KeepLook(g.ctx, g.tenant, f[0], run, b)
	require.NoError(t, err)
	require.True(t, first)
	require.Equal(t, b, look.Person)
	require.Equal(t, "Q", look.Name)
	look, first, err = g.a.KeepLook(g.ctx, g.tenant, f[0], run, a)
	require.NoError(t, err)
	require.False(t, first)
	require.Equal(t, b, look.Person, "the first one counts")
	require.Equal(t, before, finding())
	list, c := g.list(g.ctx, g.tenant, a, nil, "")
	require.Equal(t, aitriagedom.StateLooked, list[f[0]].State)
	require.Zero(t, c.NeedsLook)

	for name, x := range map[string][3]shared.ID{
		"another organization": {g.other, f[0], run}, "another finding": {g.tenant, f[1], run}, "no answer": {g.tenant, f[0], shared.NewID()},
	} {
		_, _, err = g.a.KeepLook(g.ctx, x[0], x[1], x[2], a)
		require.ErrorIs(t, err, shared.ErrNotFound, name)
	}
	waiting, err := g.ask(a, aitriagedom.LanePress, f[1])
	require.NoError(t, err)
	_, _, err = g.a.KeepLook(g.ctx, g.tenant, f[1], waiting[0].Run, a)
	require.ErrorIs(t, err, shared.ErrNotFound, "no answer yet")

	g.exec(`DELETE FROM users WHERE id = $1`, b.String())
	require.Equal(t, aitriagedom.StateLooked, g.state(f[0]).State)
	require.True(t, g.state(f[0]).Look.Person.IsZero())
	g.asked(a, f[0], aitriagedom.LanePress, "real", "low")
	_, _, err = g.a.KeepLook(g.ctx, g.tenant, f[0], run, a)
	require.ErrorIs(t, err, aitriagedom.ErrAnswerReplaced)
}

// Paid again: the same content after its first answer, and what failed after it
// had used tokens. Not the first answer, other content, a free failure, a check,
// or another day.
func TestAIQuestions_PaidRepeats(t *testing.T) {
	g := newAnswersRig(t)
	who, f := g.person(), g.findings(1)[0]
	day := time.Now().UTC().Truncate(24 * time.Hour)
	run := g.asked(who, f, aitriagedom.LanePress, "real", "high")
	paid := func(want int) {
		t.Helper()
		n, err := g.a.PaidRepeats(g.ctx, g.tenant, f, run, day)
		require.NoError(t, err)
		require.Equal(t, want, n)
	}
	paid(0)
	run = g.asked(who, f, aitriagedom.LanePress, "real", "high")
	paid(1)
	for i, tokens := range []int{0, 7} {
		q, err := g.ask(who, aitriagedom.LanePress, f)
		require.NoError(t, err)
		g.failed(q[0].Run, tokens)
		paid(1 + i)
	}
	g.asked(who, f, aitriagedom.LaneCheck, "real", "high")
	paid(2)
	other := g.asked(who, f, aitriagedom.LanePress, "real", "high")
	g.exec(`UPDATE ai_triage_results SET metadata = '{"input_hash":"h2"}' WHERE id = $1`, other.String())
	paid(2)
	n, err := g.a.PaidRepeats(g.ctx, g.other, f, run, day)
	require.NoError(t, err)
	require.Zero(t, n)
	g.exec(`UPDATE ai_triage_results SET requested_at = requested_at - interval '1 day' WHERE finding_id = $1`, f.String())
	paid(0)
}

// Everybody who pressed is told, whoever pressed first.
func TestAIQuestions_Askers(t *testing.T) {
	g := newAnswersRig(t)
	a, b, f := g.person(), g.person(), g.findings(1)[0]
	run := g.asked(a, f, aitriagedom.LanePress, "real", "high")
	q, err := g.ask(a, aitriagedom.LanePress, f)
	require.NoError(t, err)
	_, err = g.ask(b, aitriagedom.LaneChosen, f)
	require.NoError(t, err)
	got, err := g.a.Askers(g.ctx, g.tenant, q[0].Run)
	require.NoError(t, err)
	require.ElementsMatch(t, []shared.ID{a, b}, got)
	got, err = g.a.Askers(g.ctx, g.tenant, run)
	require.NoError(t, err)
	require.Equal(t, []shared.ID{a}, got)
	got, err = g.a.Askers(g.ctx, g.other, run)
	require.NoError(t, err)
	require.Empty(t, got)
}

// An unread notice takes in more for as long as it says, and then leads to the
// list. An older one does not.
func TestNotification_MergeWindowAndMergedURL(t *testing.T) {
	g := newAnswersRig(t)
	who := g.person()
	g.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, who.String(), g.tenant.String())
	repo := postgres.NewNotificationRepository(&postgres.DB{DB: g.db})
	add := func() {
		t.Helper()
		n := notification.NewNotification(notification.NotificationParams{
			TenantID: g.tenant, Audience: notification.AudienceUser, AudienceID: &who,
			NotificationType: notification.TypeSystemAlert, Title: "one", Message: notification.Msg("ai_question.done"), ResourceType: "ai_question", ResourceID: &who,
			URL: "/findings/x", MergeWindow: 48 * time.Hour, MergedURL: "/ai-work",
			ListMerge: func(_, in *notification.Message) (*notification.Message, string, string, error) {
				return in, "many", "", nil
			},
		})
		require.NoError(t, repo.CreateListMerged(g.ctx, n, n.ListMerge()))
	}
	rows := func() string {
		return g.one(`SELECT string_agg(title || ' ' || url || ' ' || coalesced_count, ', ' ORDER BY created_at) FROM notifications WHERE audience_id = $1`, who.String())
	}
	add()
	require.Equal(t, "one /findings/x 1", rows())
	g.exec(`UPDATE notifications SET created_at = now() - interval '47 hours' WHERE audience_id = $1`, who.String())
	add()
	require.Equal(t, "many /ai-work 2", rows())
	g.exec(`UPDATE notifications SET created_at = now() - interval '49 hours' WHERE audience_id = $1`, who.String())
	add()
	require.Equal(t, "many /ai-work 2, one /findings/x 1", rows())
}

// Up, down, up, and up again changes nothing.
func TestMigration_AIAnswerLooks(t *testing.T) {
	g := newAnswersRig(t)
	const dir = "../../migrations"
	owner := testdb.OpenMigrator(t)
	tx, err := owner.BeginTx(g.ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, way := range []string{"down", "up", "up"} {
		files, err := filepath.Glob(filepath.Join(dir, "*_ai_answer_looks."+way+".sql"))
		require.NoError(t, err)
		require.Len(t, files, 1)
		statements, err := os.ReadFile(files[0])
		require.NoError(t, err)
		_, err = tx.ExecContext(g.ctx, string(statements))
		require.NoError(t, err)
		var there bool
		require.NoError(t, tx.QueryRowContext(g.ctx, `SELECT to_regclass('ai_answer_looks') IS NOT NULL`).Scan(&there))
		require.Equal(t, way == "up", there)
	}
}
