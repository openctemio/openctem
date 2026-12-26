package aitriage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/infra/llm"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	pentestdom "github.com/openctemio/openctem/server/pkg/domain/pentest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// fpTriageAs is fpTriageJSON with the scanner's own severity: a differing one is
// for a person to look at, and files nothing whoever asked.
func fpTriageAs(s vulnerability.Severity) string {
	return strings.Replace(fpTriageJSON, `"severity_assessment":"high"`, `"severity_assessment":"`+s.String()+`"`, 1)
}

// pressModel answers the analysis and the question for a ground.
type pressModel struct {
	analysis, ground string
	err              error
	asked            int
}

func (*pressModel) Name() string    { return "small" }
func (*pressModel) Model() string   { return "small-1" }
func (*pressModel) Validate() error { return nil }
func (m *pressModel) Complete(_ context.Context, r llm.CompletionRequest) (*llm.CompletionResponse, error) {
	out := &llm.CompletionResponse{Content: m.analysis, PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40}
	if asksAgain(r) {
		return &llm.CompletionResponse{Content: agrees}, nil
	}
	if !asksForGround(r) {
		return out, nil
	}
	m.asked++
	out.Content = m.ground
	return out, m.err
}

// A request rests on evidence: a likelihood alone files nothing. The result of
// the press is kept either way.
func TestAITriage_ARequestNeedsEvidence(t *testing.T) {
	fp := says("likely_false_positive", notThere)
	for name, tc := range map[string]struct {
		evidence EvidenceReader
		ground   string
		err      error
		mode     aidom.UseCaseMode
		asked    int
		filed    int
		notFiled string
	}{
		"with evidence":           {evidence: webEvidence(true), ground: fp, asked: 1, filed: 1},
		"no evidence of its kind": {evidence: webEvidence(false), ground: fp, asked: 1, notFiled: aitriagedom.NotFiledNoEvidence},
		"real after all":          {evidence: webEvidence(true), ground: says("real", notThere), asked: 1, notFiled: aitriagedom.NotFiledNoEvidence},
		"a quote nobody sent":     {evidence: webEvidence(true), ground: says("likely_false_positive", "made up"), asked: 1, notFiled: aitriagedom.NotFiledNoEvidence},
		"no answer":               {evidence: webEvidence(true), err: errors.New("away"), asked: 1, notFiled: aitriagedom.NotFiledNoAnswer},
		"evidence cannot be read": {evidence: fakeEvidence{err: errors.New("away")}, notFiled: aitriagedom.NotFiledNoAnswer},
		"nothing reads evidence":  {notFiled: aitriagedom.NotFiledNoEvidence},
		"suggestions ask no more": {evidence: webEvidence(true), ground: fp, mode: aidom.UseCaseSuggest},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEgressHarness(t)
			model := &pressModel{analysis: fpTriageAs(vulnerability.SeverityMedium), ground: tc.ground, err: tc.err}
			h.svc.llmFactory = fakeFactory{p: model}
			h.svc.SetCheckQuestions(nil, tc.evidence)
			set := autoApply()
			set.Ceiling = "restricted"
			if tc.mode != "" {
				set.Mode = tc.mode
			}
			h.svc.SetUseCases(fakeUseCases{set: set})
			proposer := &fakeProposer{}
			h.svc.SetFalsePositiveProposer(proposer)
			f, err := vulnerability.NewFinding(h.tenantID, shared.NewID(), vulnerability.FindingSourceDAST, "tool", vulnerability.SeverityMedium, "msg")
			require.NoError(t, err)
			f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0) // the evidence of the verdict
			h.findings[f.ID()] = f
			row, err := aitriagedom.NewTriageResult(h.tenantID, f.ID(), aitriagedom.TriageTypeManual, nil)
			require.NoError(t, err)
			require.NoError(t, h.triage.Create(context.Background(), row))
			require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
			require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
			require.Equal(t, "s", row.AnalysisSummary())
			require.Equal(t, tc.asked, model.asked)
			require.Equal(t, tc.filed, proposer.calls)
			require.Equal(t, tc.notFiled, row.NotFiled())
			require.Equal(t, 40*(1+tc.asked), row.TotalTokens(), "both questions are counted")
			if tc.filed == 1 {
				require.Contains(t, proposer.rationale, notThere, "who decides reads the quote")
			}
		})
	}
}

type rightsNow struct {
	may  bool
	err  error
	seen []shared.ID
	// then changes the answer after the first question about them: the second
	// question to the model takes time.
	then func(*rightsNow)
}

func (r *rightsNow) UsesAI(context.Context, shared.ID, shared.ID) (bool, error) { return r.may, r.err }

func (r *rightsNow) MayTriage(_ context.Context, tenant, person, finding shared.ID) (bool, error) {
	r.seen = []shared.ID{tenant, person, finding}
	may, err := r.may, r.err
	if r.then != nil {
		r.then(r)
		r.then = nil
	}
	return may, err
}

// A confident verdict files a request only while the person who asked still has
// their rights. Otherwise the result is kept, and says why nothing was filed.
func TestAITriage_TheRequestersRightsWhenTheResultIsUsed(t *testing.T) {
	for name, tc := range map[string]struct {
		rights   RequesterRights
		auto     bool
		pentest  bool
		high     bool
		mode     aidom.UseCaseMode
		filed    int
		notFiled string
		calls    int // to the model: the second question is asked only when a request may be filed
	}{
		"still theirs":            {rights: &rightsNow{may: true}, mode: aidom.UseCaseAutoApply, filed: 1, calls: 2},
		"lost meanwhile":          {rights: &rightsNow{}, mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledRights, calls: 1},
		"not readable":            {rights: &rightsNow{may: true, err: errors.New("away")}, mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledUnchecked, calls: 1},
		"no check wired":          {mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledUnchecked, calls: 1},
		"automatic, nobody asked": {rights: &rightsNow{}, auto: true, mode: aidom.UseCaseAutoApply, filed: 1, calls: 2},
		"a pentest finding":       {rights: &rightsNow{may: true}, pentest: true, mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledPentest, calls: 1},
		"files nothing anyway":    {rights: &rightsNow{}, mode: aidom.UseCaseSuggest, calls: 1},
		"a high finding, never":   {rights: &rightsNow{}, high: true, mode: aidom.UseCaseAutoApply, calls: 1},
		"lost during the second question": {rights: &rightsNow{may: true, then: func(r *rightsNow) { r.may = false }},
			mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledRights, calls: 2},
		"not readable after the second question": {rights: &rightsNow{may: true, then: func(r *rightsNow) { r.err = errors.New("away") }},
			mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledUnchecked, calls: 2},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEgressHarness(t)
			useCase := autoApply()
			useCase.Mode = tc.mode
			useCase.Ceiling = "restricted"
			h.svc.SetUseCases(fakeUseCases{set: useCase})
			proposer := &countingProposer{}
			h.svc.SetFalsePositiveProposer(proposer)
			h.svc.SetRequesterRights(tc.rights)
			source := vulnerability.FindingSourceDAST
			if tc.pentest {
				source = vulnerability.FindingSourcePentest
			}
			severity := vulnerability.SeverityMedium
			if tc.high {
				severity = vulnerability.SeverityHigh
			}
			h.llm.resp, h.llm.second = fpTriageAs(severity), `{"false_positive":true,"severity":"info"}`
			f, err := vulnerability.NewFinding(h.tenantID, shared.NewID(), source, "tool", severity, "msg")
			require.NoError(t, err)
			if tc.pentest {
				id := h.campaign(t, pentestdom.TLPClear, false).ID()
				f.SetPentestCampaignID(&id)
			}
			f.SetLocation("tests/fixtures/app.py", 7, 7, 0, 0) // the evidence of the verdict
			h.findings[f.ID()] = f
			person := shared.NewID()
			asked := &person
			if tc.auto {
				asked = nil
			}
			row, err := aitriagedom.NewTriageResult(h.tenantID, f.ID(), aitriagedom.TriageTypeManual, asked)
			require.NoError(t, err)
			require.NoError(t, h.triage.Create(context.Background(), row))

			require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
			require.Equal(t, aitriagedom.TriageStatusCompleted, row.Status())
			require.Equal(t, "s", row.AnalysisSummary(), "the result is not lost")
			require.Equal(t, tc.filed, proposer.n)
			require.Equal(t, tc.calls, h.llm.calls)
			require.Equal(t, tc.notFiled, row.NotFiled())
			if r, ok := tc.rights.(*rightsNow); ok && tc.notFiled == aitriagedom.NotFiledRights {
				require.Equal(t, []shared.ID{h.tenantID, person, f.ID()}, r.seen)
			}
		})
	}
}
