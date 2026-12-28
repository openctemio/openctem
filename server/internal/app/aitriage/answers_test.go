package aitriage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// fakeAnswers reads the harness's queue and rows.
type fakeAnswers struct {
	aitriagedom.Answers
	q       *memQueue
	stands  aitriagedom.Answer
	repeats int
	since   time.Time
	err     error
}

func (f *fakeAnswers) AnswerOf(context.Context, shared.ID, shared.ID) (*aitriagedom.Answer, error) {
	return &f.stands, f.err
}

func (f *fakeAnswers) PaidRepeats(_ context.Context, _, _, _ shared.ID, since time.Time) (int, error) {
	f.since = since
	return f.repeats, f.err
}

func (f *fakeAnswers) KeepSent(context.Context, shared.ID, shared.ID, aitriagedom.Settings) error {
	return nil
}

func (f *fakeAnswers) Givers(context.Context, shared.ID, []shared.ID) (map[shared.ID]aitriagedom.Giver, error) {
	return nil, f.err
}

func (f *fakeAnswers) Automatic(context.Context, shared.ID, []shared.ID) (map[shared.ID]aitriagedom.AskingRule, error) {
	return nil, f.err
}

func (f *fakeAnswers) Askers(_ context.Context, _, run shared.ID) (out []shared.ID, _ error) {
	f.q.mu.Lock()
	defer f.q.mu.Unlock()
	for _, r := range f.q.runs {
		if r.Run == run {
			out = append(out, r.people...)
		}
	}
	return out, nil
}

type fakeBell struct {
	rang []notification.NotificationParams
}

func (b *fakeBell) Notify(_ context.Context, p notification.NotificationParams) error {
	b.rang = append(b.rang, p)
	return nil
}

func answersRig(t *testing.T) (*egressHarness, *fakeAnswers, *fakeBell, *fakeRights) {
	h := newEgressHarness(t)
	a, b, r := &fakeAnswers{q: h.queue, stands: aitriagedom.Answer{State: aitriagedom.StateAgrees}}, &fakeBell{}, &fakeRights{gone: map[shared.ID]bool{}}
	h.svc.SetAnswers(a)
	h.svc.SetBell(b)
	h.svc.SetRequesterRights(r)
	return h, a, b, r
}

// The first press never pays for what has been answered already. "Again" pays
// three times a day and is then refused, and a refusal queues nothing.
func TestRepeats_ThreeADay(t *testing.T) {
	h, a, _, _ := answersRig(t)
	who := shared.NewID()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	first, err := h.press(f, who, false)
	require.NoError(t, err)
	h.answer(t, first, f)
	calls := h.llm.calls

	a.repeats = aitriagedom.MaxRepeatsADay
	free, err := h.press(f, who, false)
	require.NoError(t, err)
	require.NotNil(t, free.Result)
	require.Equal(t, calls, h.llm.calls, "the first press paid for unchanged content")

	_, err = h.press(f, who, true)
	var limit *aitriagedom.RepeatLimitError
	require.ErrorAs(t, err, &limit)
	require.Equal(t, aitriagedom.MaxRepeatsADay, limit.Limit)
	require.Equal(t, a.since.Add(24*time.Hour), limit.Until)
	require.Equal(t, time.UTC, a.since.Location())
	require.Zero(t, a.since.Hour())
	require.Len(t, h.queue.runs, 1)

	id := who.String()
	bulk, err := h.svc.RequestBulkTriage(context.Background(), BulkTriageRequest{TenantID: h.tenantID.String(), FindingIDs: []string{f.ID().String()}, UserID: &id, Again: true})
	require.NoError(t, err)
	require.Equal(t, []BulkTriageJob{{FindingID: f.ID().String(), Status: bulkFailed, Error: refusedRepeat}}, bulk.Jobs)

	a.repeats--
	again, err := h.press(f, who, true)
	require.NoError(t, err)
	require.Len(t, h.queue.runs, 2)
	a.repeats++
	joined, err := h.press(f, shared.NewID(), true)
	require.NoError(t, err, "to join a run costs nothing")
	require.True(t, joined.Joined)
	h.answer(t, again, f)

	// What changed is a new question, whatever was asked today.
	f.SetTitle("SQL injection in the search form")
	_, err = h.press(f, who, true)
	require.NoError(t, err)
}

// How often it was asked cannot be read: nothing is paid for.
func TestRepeats_NotReadable(t *testing.T) {
	h, a, _, _ := answersRig(t)
	who := shared.NewID()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	first, err := h.press(f, who, false)
	require.NoError(t, err)
	h.answer(t, first, f)
	a.err = errors.New("no database")
	_, err = h.press(f, who, true)
	require.ErrorIs(t, err, a.err)
	require.Len(t, h.queue.runs, 1)
}

// Everybody who asked is told once, by a notice without the finding's title and
// without a word of the AI. Who lost the right is not told.
func TestBell_WhoIsTold(t *testing.T) {
	h, a, bell, rights := answersRig(t)
	one, two, gone := shared.NewID(), shared.NewID(), shared.NewID()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	r, err := h.press(f, one, false)
	require.NoError(t, err)
	for _, p := range []shared.ID{two, gone} {
		_, err = h.press(f, p, false)
		require.NoError(t, err)
	}
	rights.gone[gone] = true
	a.stands = aitriagedom.Answer{State: aitriagedom.StateDiffersScanner, NeedsLook: true}
	h.llm.resp = `{"severity_assessment":"low","severity_justification":"CANARY","risk_score":50,"exploitability":"medium","exploitability_details":"CANARY",` +
		`"business_impact":"CANARY","false_positive_likelihood":0.1,"false_positive_reason":"CANARY","priority_rank":50,"remediation_steps":[],"summary":"CANARY"}`
	severity, status := f.Severity(), f.Status()
	h.answer(t, r, f)

	require.Len(t, bell.rang, 2)
	for i, p := range []shared.ID{one, two} {
		n := bell.rang[i]
		require.Equal(t, p, *n.AudienceID)
		require.Equal(t, h.tenantID, n.TenantID)
		require.Equal(t, codeLook, n.Message.Code)
		require.Equal(t, "/findings/"+f.ID().String(), n.URL)
		raw, err := json.Marshal([]any{n.Title, n.Body, n.Message})
		require.NoError(t, err)
		require.NotContains(t, string(raw), f.Title())
		require.NotContains(t, string(raw), "CANARY")
	}
	require.Equal(t, severity, f.Severity())
	require.Equal(t, status, f.Status())
}

// Nobody is told while the module or AI is off, about a finding no list shows,
// when a right cannot be read, or about a run nobody asked for.
func TestBell_Silent(t *testing.T) {
	for name, quiet := range map[string]func(*egressHarness, *fakeAnswers, *fakeRights){
		"module off":          func(h *egressHarness, _ *fakeAnswers, _ *fakeRights) { h.svc.modules = aiTriageOff{} },
		"AI off":              func(h *egressHarness, _ *fakeAnswers, _ *fakeRights) { h.ai.s.Mode = tenant.AIModeDisabled },
		"hidden finding":      func(_ *egressHarness, a *fakeAnswers, _ *fakeRights) { a.stands.Hidden = true },
		"rights not readable": func(_ *egressHarness, _ *fakeAnswers, r *fakeRights) { r.err = errors.New("no database") },
		"nobody asked":        func(h *egressHarness, _ *fakeAnswers, _ *fakeRights) { h.queue.runs[0].people = nil },
		"nothing in the way":  func(*egressHarness, *fakeAnswers, *fakeRights) {},
	} {
		t.Run(name, func(t *testing.T) {
			h, a, bell, rights := answersRig(t)
			f := h.finding(t, vulnerability.FindingSourceDAST, nil)
			r, err := h.press(f, shared.NewID(), false)
			require.NoError(t, err)
			quiet(h, a, rights)
			h.svc.tellAskers(context.Background(), h.tenantID, f.ID(), shared.MustIDFromString(r.JobID), false)
			if name == "nothing in the way" {
				require.Len(t, bell.rang, 1, "the other cases prove something only when this one rings")
				return
			}
			require.Empty(t, bell.rang)
		})
	}
}

// Without an answer they are told that, once, also when an administrator ended
// the run. Who takes their own request back is not told.
func TestBell_NoAnswer(t *testing.T) {
	ctx := context.Background()
	h, _, bell, _ := answersRig(t)
	who := shared.NewID()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	r, err := h.press(f, who, false)
	require.NoError(t, err)
	h.llm.resp = "no answer at all"
	require.Error(t, h.svc.ProcessTriage(ctx, shared.MustIDFromString(r.JobID), h.tenantID, f.ID()))
	require.Len(t, bell.rang, 1)
	require.Equal(t, codeFailed, bell.rang[0].Message.Code)

	other := h.finding(t, vulnerability.FindingSourceDAST, nil)
	_, err = h.press(other, who, false)
	require.NoError(t, err)
	require.NoError(t, h.svc.CancelRun(ctx, h.tenantID.String(), other.ID().String(), shared.NewID()))
	require.Len(t, bell.rang, 2)

	mine := h.finding(t, vulnerability.FindingSourceDAST, nil)
	_, err = h.press(mine, who, false)
	require.NoError(t, err)
	require.NoError(t, h.svc.CancelRequest(ctx, h.tenantID.String(), mine.ID().String(), who))
	require.Len(t, bell.rang, 2, "their own cancel")
}

// Many notices become one: the numbers grow, also over a stored message, whose
// numbers come back as floats.
func TestBell_OneNoticeForMany(t *testing.T) {
	org, who := shared.NewID(), shared.NewID()
	n := questionNotice(org, who, shared.NewID(), false, true)
	require.Equal(t, who, *n.ResourceID)
	require.Equal(t, "/ai-work", n.MergedURL)
	raw, err := json.Marshal(n.Message.Params)
	require.NoError(t, err)
	stored := &notification.Message{Code: n.Message.Code}
	require.NoError(t, json.Unmarshal(raw, &stored.Params))
	merged, title, body, err := moreQuestions(stored, questionNotice(org, who, shared.NewID(), false, false).Message)
	require.NoError(t, err)
	require.Equal(t, codeManyLook, merged.Code)
	require.Equal(t, "2 AI questions have ended", title)
	require.Equal(t, "Need a look: 1.", body)
	merged, _, _, err = moreQuestions(merged, questionNotice(org, who, shared.NewID(), true, false).Message)
	require.NoError(t, err)
	require.Equal(t, 3, merged.Params[paramCount])
	require.NoError(t, merged.Validate())
	_, _, _, err = moreQuestions(nil, n.Message)
	require.Error(t, err)
}

// Only a person looks at an answer.
func TestLook_NeedsAPerson(t *testing.T) {
	h, _, _, _ := answersRig(t)
	_, err := h.svc.LookAt(context.Background(), h.tenantID.String(), shared.NewID().String(), shared.NewID().String(), shared.ID{})
	require.ErrorIs(t, err, aitriagedom.ErrPersonNeeded)
}

// The audit entry of a run that ended names the person it was done for: who asked
// first. One nobody asked for names nobody.
func TestAudit_NamesWhoAsked(t *testing.T) {
	h, _, _, _ := answersRig(t)
	first, second := shared.NewID(), shared.NewID()
	f := h.finding(t, vulnerability.FindingSourceDAST, nil)
	r, err := h.press(f, first, false)
	require.NoError(t, err)
	_, err = h.press(f, second, false)
	require.NoError(t, err)
	ctx := context.Background()
	require.Equal(t, map[string]any{"a": 1, "given_by": first.String()}, h.svc.withGiver(ctx, h.tenantID.String(), r.JobID, map[string]any{"a": 1}))
	require.Equal(t, map[string]any{}, h.svc.withGiver(ctx, h.tenantID.String(), shared.NewID().String(), map[string]any{}))
}

// A list shows one line of an answer, whatever the model wrote.
func TestInOneLine(t *testing.T) {
	long := strings.Repeat("ơ", maxReasonLine+50)
	for name, c := range map[string]struct{ written, verdict, reason string }{
		"none":           {"", "", ""},
		"not readable":   {`{"verdict":`, "", ""},
		"no reason":      {`{"verdict":"cannot_tell","why":"no_evidence"}`, "cannot_tell", ""},
		"first of many":  {`{"verdict":"real","reasons":[{"text":" \n "},{"text":"open\n\tto  all"},{"text":"b"}]}`, "real", "open to all"},
		"cut on letters": {`{"verdict":"real","reasons":[{"text":"` + long + `"}]}`, "real", strings.Repeat("ơ", maxReasonLine-1) + "…"},
	} {
		t.Run(name, func(t *testing.T) {
			verdict, reason := inOneLine(c.written)
			require.Equal(t, c.verdict, verdict)
			require.Equal(t, c.reason, reason)
		})
	}
}
