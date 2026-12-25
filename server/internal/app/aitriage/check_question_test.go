package aitriage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiquestion"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// scripted answers its calls in turn.
type scripted struct {
	says []string
	by   []string // the models that answer, as the provider names them
	got  []llm.CompletionRequest
	cut  bool
	err  error
}

func (*scripted) Name() string    { return "small" }
func (*scripted) Model() string   { return "small-1" }
func (*scripted) Validate() error { return nil }
func (m *scripted) Complete(_ context.Context, r llm.CompletionRequest) (*llm.CompletionResponse, error) {
	m.got = append(m.got, r)
	if m.err != nil {
		return nil, m.err
	}
	out := &llm.CompletionResponse{Content: m.says[min(len(m.got), len(m.says))-1], PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40}
	if len(m.by) > 0 {
		out.Model = m.by[min(len(m.got), len(m.by))-1]
	}
	if m.cut {
		out.StopReason = "length"
	}
	return out, nil
}

type keptVerdicts struct{ all map[shared.ID]aicheck.Kept }

func (k *keptVerdicts) KeepVerdict(_ context.Context, _, run shared.ID, v aicheck.Kept) error {
	k.all[run] = v
	return nil
}

type fakeEvidence struct {
	e   QuestionEvidence
	err error
	off bool // the switch of the connection
}

func (f fakeEvidence) ForQuestion(context.Context, *vulnerability.Finding, tenant.AIConnection, aipolicy.Class, []string) (QuestionEvidence, error) {
	return f.e, f.err
}

const notThere = "HTTP/1.1 404 Not Found"

func (f fakeEvidence) Sends(context.Context, shared.ID, tenant.AIConnection, aipolicy.Class) (bool, error) {
	return !f.off, f.err
}

func webEvidence(enough bool) fakeEvidence {
	return fakeEvidence{e: QuestionEvidence{Texts: []aiquestion.Text{{Field: aipolicy.FieldFindingSnippet, Text: notThere + "\nServer: x"}}, GroupKey: "g",
		Enough: func(bool) (bool, []aipolicy.Field) { return enough, nil }}}
}

func says(v, quote string) string {
	b, _ := json.Marshal(map[string]any{"verdict": v, "reasons": []map[string]string{{"text": "the page is not there", "quote": quote}}, "missing": []string{}})
	return string(b)
}

type questionRig struct {
	*egressHarness
	kept  *keptVerdicts
	model *scripted
	f     *vulnerability.Finding
	row   *aitriagedom.TriageResult
}

func newQuestionRig(t *testing.T, severity vulnerability.Severity, model *scripted, ev EvidenceReader) *questionRig {
	h := newEgressHarness(t)
	h.svc.llmFactory = fakeFactory{p: model}
	k := &keptVerdicts{all: map[shared.ID]aicheck.Kept{}}
	h.svc.SetCheckQuestions(k, ev)
	set := autoApply()
	set.Ceiling = "restricted"
	h.svc.SetUseCases(fakeUseCases{set: set})
	f, err := vulnerability.NewFinding(h.tenantID, shared.NewID(), vulnerability.FindingSourceDAST, "tool", severity, "Backup file found on the server")
	require.NoError(t, err)
	h.findings[f.ID()] = f
	row := h.pendingRow(t, f)
	require.NoError(t, row.MarkProcessing())
	return &questionRig{egressHarness: h, kept: k, model: model, f: f, row: row}
}

func (r *questionRig) ask(t *testing.T) error { return r.askOf(t.Context()) }

func (r *questionRig) askOf(ctx context.Context) error {
	return r.svc.ProcessTriage(aitriagedom.WithClaim(ctx, aitriagedom.ClaimedRun{Run: r.row.ID(), Tenant: r.tenantID, Finding: r.f.ID(), Claim: 1, Check: true}),
		r.row.ID(), r.tenantID, r.f.ID())
}

// The answer of a check is one of three, with a quote that was sent. No severity
// and no risk is made up for the finding's page.
func TestCheckQuestion_AnswerIsKept(t *testing.T) {
	r := newQuestionRig(t, vulnerability.SeverityMedium, &scripted{says: []string{says("likely_false_positive", notThere)}}, webEvidence(true))
	require.NoError(t, r.ask(t))
	got := r.kept.all[r.row.ID()]
	require.Equal(t, aicheck.LikelyFalsePositive, got.Verdict)
	require.Len(t, got.Reasons, 1)
	require.Equal(t, notThere, got.Reasons[0].Quote)
	require.Equal(t, string(aipolicy.FieldFindingSnippet), got.Reasons[0].Field)
	require.Empty(t, got.Second)
	row := r.triage.rows[r.row.ID()]
	require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
	require.Empty(t, row.SeverityAssessment())
	require.Equal(t, 40, row.TotalTokens())
	require.Equal(t, "small-1", row.LLMModel())
	require.Len(t, r.model.got, 1)
	require.Contains(t, r.model.got[0].UserPrompt, notThere)
	// A later press is a question of its own.
	require.True(t, strings.HasPrefix(row.Input(), "check:"))
}

// Critical, High and known exploited findings are asked twice. The second
// question does not hold the first answer, and two answers make none.
func TestCheckQuestion_AskedTwice(t *testing.T) {
	fp, real := says("likely_false_positive", notThere), says("real", notThere)
	for name, tc := range map[string]struct {
		severity  vulnerability.Severity
		exploited bool
		says      []string
		calls     int
		verdict   aicheck.Verdict
		why       aicheck.Why
	}{
		"high, the same twice": {vulnerability.SeverityHigh, false, []string{fp, fp}, 2, aicheck.LikelyFalsePositive, ""},
		"high, two answers":    {vulnerability.SeverityHigh, false, []string{real, fp}, 2, aicheck.CannotTell, aicheck.WhyTwoAnswers},
		"low and exploited":    {vulnerability.SeverityLow, true, []string{fp, real}, 2, aicheck.CannotTell, aicheck.WhyTwoAnswers},
		"low":                  {vulnerability.SeverityLow, false, []string{fp}, 1, aicheck.LikelyFalsePositive, ""},
		"high, cannot tell":    {vulnerability.SeverityHigh, false, []string{says("cannot_tell", notThere)}, 1, aicheck.CannotTell, aicheck.WhyModel},
	} {
		t.Run(name, func(t *testing.T) {
			r := newQuestionRig(t, tc.severity, &scripted{says: tc.says}, webEvidence(true))
			if tc.exploited {
				r.f.SetIsInKEV(true)
			}
			require.NoError(t, r.ask(t))
			require.Len(t, r.model.got, tc.calls)
			got := r.kept.all[r.row.ID()]
			require.Equal(t, tc.verdict, got.Verdict)
			require.Equal(t, tc.why, got.Why)
			require.Equal(t, tc.calls*40, r.triage.rows[r.row.ID()].TotalTokens())
			if tc.calls == 2 {
				require.NotContains(t, r.model.got[1].UserPrompt, "likely_false_positive\"")
				require.NotContains(t, r.model.got[1].UserPrompt, "the page is not there")
			}
		})
	}
}

// With each answer goes which question it was given to, which model gave it, by
// the provider's own name, and what the first answer was by itself.
func TestCheckQuestion_SourceOfTheAnswer(t *testing.T) {
	fp, real := says("likely_false_positive", notThere), says("real", notThere)
	for name, tc := range map[string]struct {
		severity vulnerability.Severity
		says, by []string
		want     aicheck.Kept
	}{
		"one answer":       {vulnerability.SeverityLow, []string{fp}, []string{"m-2026-12"}, aicheck.Kept{First: aicheck.LikelyFalsePositive, Model: "m-2026-12"}},
		"the same twice":   {vulnerability.SeverityHigh, []string{fp, fp}, []string{"m"}, aicheck.Kept{First: aicheck.LikelyFalsePositive, Model: "m"}},
		"two answers":      {vulnerability.SeverityHigh, []string{real, fp}, []string{"m"}, aicheck.Kept{First: aicheck.Real, Model: "m"}},
		"two models":       {vulnerability.SeverityHigh, []string{fp, fp}, []string{"a", "b"}, aicheck.Kept{First: aicheck.LikelyFalsePositive, Model: "a", SecondModel: "b"}},
		"a long name":      {vulnerability.SeverityHigh, []string{fp, fp}, []string{"a\x00\n" + strings.Repeat("b", 300), "c\x1b[0m" + strings.Repeat("d", 300)}, aicheck.Kept{First: aicheck.LikelyFalsePositive, Model: "a" + strings.Repeat("b", 199), SecondModel: "c[0m" + strings.Repeat("d", 196)}},
		"a nameless model": {vulnerability.SeverityLow, []string{fp}, nil, aicheck.Kept{First: aicheck.LikelyFalsePositive}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newQuestionRig(t, tc.severity, &scripted{says: tc.says, by: tc.by}, webEvidence(true))
			require.NoError(t, r.ask(t))
			got := r.kept.all[r.row.ID()]
			require.Equal(t, aiquestion.Version, got.Question)
			require.Equal(t, tc.want, aicheck.Kept{First: got.First, Model: got.Model, SecondModel: got.SecondModel})
		})
	}
}

// An answer nobody can read is no answer: nothing is kept, the run has failed,
// and the check asks again. The same for the second question.
func TestCheckQuestion_AnswerThatCannotBeRead(t *testing.T) {
	good := says("real", notThere)
	for name, answers := range map[string][]string{
		"no JSON": {"It is real."}, "another verdict": {says("maybe", notThere)}, "two answers": {good + good}, "the second": {good, "no JSON"},
		"no word of why": {strings.Replace(good, "the page is not there", "", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			r := newQuestionRig(t, vulnerability.SeverityHigh, &scripted{says: answers}, webEvidence(true))
			require.ErrorIs(t, r.ask(t), aitriagedom.ErrTriageFailed)
			require.Empty(t, r.kept.all)
			require.Equal(t, FailInvalidResponse, r.triage.rows[r.row.ID()].ErrorMessage())
			require.Len(t, r.model.got, len(answers))
		})
	}
	r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{says: []string{"My answer: " + says("Real", notThere)}}, webEvidence(true))
	require.NoError(t, r.ask(t))
	require.Equal(t, aicheck.Real, r.kept.all[r.row.ID()].Verdict)
}

// Without evidence, or without enough of it, "likely false positive" is not
// possible, whatever the model says. Evidence that cannot be read sends nothing.
func TestCheckQuestion_Evidence(t *testing.T) {
	for name, ev := range map[string]EvidenceReader{"none wired": nil, "not enough": webEvidence(false)} {
		t.Run(name, func(t *testing.T) {
			r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{says: []string{says("likely_false_positive", "Backup file found")}}, ev)
			r.f.SetTitle("Backup file found") // the message of a web finding is not sent
			require.NoError(t, r.ask(t))
			require.Equal(t, aicheck.CannotTell, r.kept.all[r.row.ID()].Verdict)
			require.Equal(t, aicheck.WhyNoEvidence, r.kept.all[r.row.ID()].Why)
		})
	}
	r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{says: []string{"{}"}}, fakeEvidence{err: errors.New("database away")})
	require.Error(t, r.ask(t))
	require.Empty(t, r.model.got)
}

// A question the provider answers with an error of its server ends: the check
// decides whether it is this question or the connection. Without that end a
// question that always gets one would wait for a day. A question no call was made
// for, and one refused for too many calls, wait.
func TestCheckQuestion_ServerErrorEndsIt(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		code string
	}{
		"server error": {llm.ErrUnavailable, FailUnavailable},
		"overloaded":   {llm.ErrRateLimited, ""},
		"no place":     {&llm.WaitError{After: time.Second, Held: true}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{err: tc.err}, webEvidence(true))
			r.svc.llmFactory = fakeFactory{p: llm.WithPlaces(r.model, llm.NewMemoryPlaces(), "c", 5)}
			err := r.askOf(aitriagedom.WithRetriesLeft(t.Context(), true))
			row := r.triage.rows[r.row.ID()]
			require.Equal(t, tc.code, row.ErrorMessage())
			require.Empty(t, r.kept.all)
			var wait *aitriagedom.WaitsError
			require.Equal(t, tc.code == "", errors.As(err, &wait), "%v", err)
		})
	}
}

// An answer that was cut is no answer, also when it reads as one.
func TestCheckQuestion_CutAnswer(t *testing.T) {
	r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{says: []string{says("real", notThere)}, cut: true}, webEvidence(true))
	require.ErrorIs(t, r.ask(t), aitriagedom.ErrTriageFailed)
	require.Empty(t, r.kept.all)
	require.Equal(t, FailAnswerCut, r.triage.rows[r.row.ID()].ErrorMessage())
}

// What a check knows of a finding before it asks: its kind, what makes it equal
// to others, and why it may not be asked.
func TestDescribeForCheck(t *testing.T) {
	r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{}, webEvidence(true))
	add := func(src vulnerability.FindingSource, sev vulnerability.Severity, tool string) shared.ID {
		f, err := vulnerability.NewFinding(r.tenantID, shared.NewID(), src, tool, sev, "Backup file found on the server")
		require.NoError(t, err)
		r.findings[f.ID()] = f
		return f.ID()
	}
	describe := func(id shared.ID) aicheck.Item {
		items, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{id})
		require.NoError(t, err)
		require.Len(t, items, 1)
		return items[0]
	}
	same, again := describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool")), describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool"))
	require.Equal(t, "web", same.Kind)
	require.Positive(t, same.Tokens)
	require.Greater(t, describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityHigh, "tool")).Tokens, same.Tokens*3/2, "asked twice")
	require.Equal(t, same.Key, again.Key, "equal for the model")
	require.NotEqual(t, same.Key, describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityMedium, "tool")).Key, "two severities")
	require.NotEqual(t, same.Key, describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "other")).Key, "two tools")
	for _, src := range []vulnerability.FindingSource{vulnerability.FindingSourceSecret, vulnerability.FindingSourceBugBounty} {
		x, y := describe(add(src, vulnerability.SeverityLow, "tool")), describe(add(src, vulnerability.SeverityLow, "tool"))
		require.NotEqual(t, x.Key, y.Key, src)
	}
	// Two weak parameters are never one question.
	ev := webEvidence(true)
	ev.e.Parameter = "query:b"
	r.svc.SetCheckQuestions(r.kept, ev)
	b := describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool"))
	require.NotEqual(t, same.Key, b.Key)
	require.Equal(t, "query:b", b.Parameter)
	// Which parameter it is about is not clear: by itself, for this check only.
	ev.e.Unclear = true
	r.svc.SetCheckQuestions(r.kept, ev)
	x, y := describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool")), describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool"))
	require.NotEqual(t, x.Key, y.Key)
	require.True(t, x.ThisOnly)
	require.False(t, b.ThisOnly)
	// Without evidence each is asked by itself.
	r.svc.SetCheckQuestions(r.kept, nil)
	require.NotEqual(t, describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool")).Key, describe(add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool")).Key)
	// A change of what is sent changes the input; asking again does not.
	id := add(vulnerability.FindingSourceDAST, vulnerability.SeverityLow, "tool")
	before := describe(id)
	require.Equal(t, before.Input, describe(id).Input)
	r.findings[id].SetTitle("Another title")
	require.NotEqual(t, before.Input, describe(id).Input)
	// Every source has a kind: none is left without one.
	for _, src := range vulnerability.AllFindingSources() {
		require.NotEmpty(t, KindOf(src), src)
	}
	items, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{shared.NewID()})
	require.NoError(t, err)
	require.Empty(t, items, "not there")
}

// Scenario 51 of docs/specs/ai-check-findings.md: before anything is asked it is
// known which findings cannot end as a likely false positive, and why.
func TestDescribeForCheck_WhyNoFalsePositive(t *testing.T) {
	response, output, code := aipolicy.FieldFindingResponse, aipolicy.FieldFindingOutput, aipolicy.FieldFindingSnippet
	for name, tc := range map[string]struct {
		source  vulnerability.FindingSource
		needs   []aipolicy.Field
		missing map[aipolicy.Field]string
		snippet string
		enough  bool
		ceiling aidom.DataClass
		want    aicheck.NoGround
	}{
		"possible":                   {source: vulnerability.FindingSourceDAST, enough: true},
		"switch off":                 {source: vulnerability.FindingSourceDAST, needs: []aipolicy.Field{response}, missing: map[aipolicy.Field]string{response: "off"}, want: aicheck.GroundSwitchOff},
		"data level":                 {source: vulnerability.FindingSourceDAST, needs: []aipolicy.Field{response}, missing: map[aipolicy.Field]string{response: "class"}, want: aicheck.GroundDataLevel},
		"nothing recorded":           {source: vulnerability.FindingSourceDAST, needs: []aipolicy.Field{response}, missing: map[aipolicy.Field]string{response: "none"}, want: aicheck.GroundNotRecorded},
		"cut, no known place":        {source: vulnerability.FindingSourceDAST, needs: []aipolicy.Field{response}, missing: map[aipolicy.Field]string{response: "cut"}, want: aicheck.GroundNotRecorded},
		"code, data level":           {source: vulnerability.FindingSourceSAST, needs: []aipolicy.Field{code}, snippet: "eval(x)", ceiling: "internal", want: aicheck.GroundDataLevel},
		"code, one line":             {source: vulnerability.FindingSourceSAST, needs: []aipolicy.Field{code}, snippet: "eval(x)", want: aicheck.GroundTooFewLines},
		"code, none recorded":        {source: vulnerability.FindingSourceSAST, needs: []aipolicy.Field{code}, want: aicheck.GroundNotRecorded},
		"no code, the output is off": {source: vulnerability.FindingSourceIaC, needs: []aipolicy.Field{code}, missing: map[aipolicy.Field]string{output: "off"}, want: aicheck.GroundSwitchOff},
		"a leaked secret":            {source: vulnerability.FindingSourceSecret, want: aicheck.GroundNever},
		"orders in it":               {source: vulnerability.FindingSourceDAST, want: aicheck.GroundNever},
	} {
		t.Run(name, func(t *testing.T) {
			ev := webEvidence(tc.enough)
			ev.e.Enough = func(bool) (bool, []aipolicy.Field) { return tc.enough, tc.needs }
			ev.e.Missing = tc.missing
			r := newQuestionRig(t, vulnerability.SeverityLow, &scripted{}, ev)
			f, err := vulnerability.NewFinding(r.tenantID, shared.NewID(), tc.source, "tool", vulnerability.SeverityLow, "Backup file found on the server")
			require.NoError(t, err)
			f.SetSnippet(tc.snippet)
			if tc.ceiling != "" {
				set := autoApply()
				set.Ceiling = tc.ceiling
				r.svc.SetUseCases(fakeUseCases{set: set})
			}
			r.findings[f.ID()] = f
			items, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{f.ID()})
			require.NoError(t, err)
			require.Len(t, items, 1)
			require.Empty(t, items[0].LeftOut)
			require.Equal(t, tc.want, items[0].NoGround)
		})
	}
}

// A finding about a credential whose value is hidden: a place holder and a live
// password look the same, so no model is asked, nothing is a false positive, a
// person gets it with the reason, and its answer is nobody else's.
func TestCheckQuestion_HiddenValueGoesToAPerson(t *testing.T) {
	r := newQuestionRig(t, vulnerability.SeverityHigh, &scripted{says: []string{says("likely_false_positive", "password")}}, webEvidence(true))
	add := func(value string, set func(*vulnerability.Finding)) *vulnerability.Finding {
		f, err := vulnerability.NewFinding(r.tenantID, shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityMedium, "Check of the settings")
		require.NoError(t, err)
		f.SetLocation("app/settings.py", 3, 3, 0, 0)
		f.SetSnippet("password = " + value)
		set(f)
		r.findings[f.ID()] = f
		return f
	}
	describe := func(f *vulnerability.Finding) aicheck.Item {
		items, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{f.ID()})
		require.NoError(t, err)
		require.Len(t, items, 1)
		return items[0]
	}
	for name, set := range map[string]func(*vulnerability.Finding){
		"CWE-259":  func(f *vulnerability.Finding) { _ = f.SetClassification("", nil, "", []string{"CWE-259"}, nil) },
		"CWE-321":  func(f *vulnerability.Finding) { _ = f.SetClassification("", nil, "", []string{"cwe-321"}, nil) },
		"CWE-798":  func(f *vulnerability.Finding) { _ = f.SetClassification("", nil, "", []string{"CWE-798"}, nil) },
		"the rule": func(f *vulnerability.Finding) { f.SetRuleID("python.hardcoded-api_key") },
		"title":    func(f *vulnerability.Finding) { f.SetTitle("Hard-coded password") },
	} {
		t.Run(name, func(t *testing.T) {
			r.model.got = nil
			a, b := add(`"changeme-please"`, set), add(`"Tr0ub4dor-3xyz9"`, set)
			x, y := describe(a), describe(b)
			require.Equal(t, aicheck.NoGround("value_hidden"), x.NoGround)
			require.NotEqual(t, x.Key, y.Key, "two values are one question")
			require.True(t, x.ThisOnly)
			require.Zero(t, x.Tokens)

			row := r.pendingRow(t, a)
			require.NoError(t, row.MarkProcessing())
			r.f, r.row = a, row
			require.NoError(t, r.ask(t))
			require.Empty(t, r.model.got, "a model was asked")
			require.Equal(t, aicheck.Decided{Verdict: aicheck.CannotTell, Why: "value_hidden"}, r.kept.all[row.ID()].Decided)
		})
	}
	// Another finding at the same line, and a value that is there to be seen.
	other := describe(add(`"changeme-please"`, func(*vulnerability.Finding) {}))
	require.Empty(t, other.NoGround)
	require.Positive(t, other.Tokens)
	require.Empty(t, describe(add(`""`, func(f *vulnerability.Finding) { f.SetTitle("Hard-coded password") })).NoGround)
}
