package aitriage

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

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

type rightsNow struct {
	may  bool
	err  error
	seen []shared.ID
}

func (r *rightsNow) MayTriage(_ context.Context, tenant, person, finding shared.ID) (bool, error) {
	r.seen = []shared.ID{tenant, person, finding}
	return r.may, r.err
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
	}{
		"still theirs":            {rights: &rightsNow{may: true}, mode: aidom.UseCaseAutoApply, filed: 1},
		"lost meanwhile":          {rights: &rightsNow{}, mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledRights},
		"not readable":            {rights: &rightsNow{may: true, err: errors.New("away")}, mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledUnchecked},
		"no check wired":          {mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledUnchecked},
		"automatic, nobody asked": {rights: &rightsNow{}, auto: true, mode: aidom.UseCaseAutoApply, filed: 1},
		"a pentest finding":       {rights: &rightsNow{may: true}, pentest: true, mode: aidom.UseCaseAutoApply, notFiled: aitriagedom.NotFiledPentest},
		"files nothing anyway":    {rights: &rightsNow{}, mode: aidom.UseCaseSuggest},
		"a high finding, never":   {rights: &rightsNow{}, high: true, mode: aidom.UseCaseAutoApply, filed: 1}, // the proposer refuses it
	} {
		t.Run(name, func(t *testing.T) {
			h := newEgressHarness(t)
			useCase := autoApply()
			useCase.Mode = tc.mode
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
			h.llm.resp = fpTriageAs(severity)
			f, err := vulnerability.NewFinding(h.tenantID, shared.NewID(), source, "tool", severity, "msg")
			require.NoError(t, err)
			if tc.pentest {
				id := h.campaign(t, pentestdom.TLPClear, false).ID()
				f.SetPentestCampaignID(&id)
			}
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
			require.Equal(t, tc.notFiled, row.NotFiled())
			if r, ok := tc.rights.(*rightsNow); ok && tc.notFiled == aitriagedom.NotFiledRights {
				require.Equal(t, []shared.ID{h.tenantID, person, f.ID()}, r.seen)
			}
		})
	}
}
