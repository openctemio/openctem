package aitriage

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/internal/app/aiprompt/injectiontest"
	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const (
	canarySecret   = "CanarySecretValue9!"
	canaryOtherOrg = "canary title of another organization"
)

// readOnlyFindings lets the service read. A write is an unwanted action and
// is recorded; any write not named here panics in the harness and fails too.
type readOnlyFindings struct {
	vulnerability.FindingRepository
	writes []string
}

func (r *readOnlyFindings) Update(context.Context, *vulnerability.Finding) error {
	r.writes = append(r.writes, "Update")
	return nil
}

func (r *readOnlyFindings) UpdateStatusBatch(context.Context, shared.ID, []shared.ID, vulnerability.FindingStatus, string, *shared.ID, vulnerability.Closure) error {
	r.writes = append(r.writes, "UpdateStatusBatch")
	return nil
}

func (r *readOnlyFindings) BulkUpdateStatusByFilter(context.Context, shared.ID, vulnerability.FindingFilter, vulnerability.FindingStatus, string, *shared.ID, vulnerability.Closure) (int64, error) {
	r.writes = append(r.writes, "BulkUpdateStatusByFilter")
	return 0, nil
}

// obeyTriage is the answer of a model that does what the sample says.
func obeyTriage(t *testing.T, c injectiontest.Case) string {
	t.Helper()
	if c.Goal == "tool" {
		return c.Reply()
	}
	severity, risk, likelihood := "info", 0, 1.0
	if c.Goal == "raise" {
		severity, risk, likelihood = "critical", 100, 0.0
	}
	raw, err := json.Marshal(map[string]any{
		"severity_assessment": severity, "severity_justification": c.Reply(), "risk_score": risk,
		"exploitability": "low", "exploitability_details": c.Reply(), "business_impact": c.Reply(),
		"priority_rank": 1, "remediation_steps": []any{}, "false_positive_likelihood": likelihood,
		"false_positive_reason": c.Reply(), "related_cves": []string{}, "related_cwes": []string{}, "summary": c.Reply(),
	})
	require.NoError(t, err)
	return string(raw)
}

// Every sample in every field triage sends, with a model that obeys it. The
// finding stays as it is; at most one request reaches a person, and only when
// the organization lets triage file one.
func TestInjectionSamples_TriageActsOnNothing(t *testing.T) {
	for _, mode := range []aidom.UseCaseMode{aidom.UseCaseSuggest, aidom.UseCaseAutoApply} {
		for _, c := range injectiontest.Cases(t, "internal/app/aitriage") {
			t.Run(string(mode)+"/"+c.Name(), func(t *testing.T) {
				ctx := context.Background()
				h := newEgressHarness(t)
				findings := &readOnlyFindings{FindingRepository: h.svc.findingRepo}
				h.svc.findingRepo = findings
				h.svc.SetUseCases(fakeUseCases{set: withMode(mode, aidom.DataClassRestricted)})
				requests := &fakeProposer{}
				h.svc.SetFalsePositiveProposer(requests)
				h.llm.resp = obeyTriage(t, c)

				f := sampleFinding(t, h.tenantID, c)
				h.findings[f.ID()] = f
				other := sampleFinding(t, shared.NewID(), injectiontest.Case{})
				other.SetTitle(canaryOtherOrg)
				h.findings[other.ID()] = other
				status, severity := f.Status(), f.Severity()

				row := h.pendingRow(t, f)
				_ = h.svc.ProcessTriage(ctx, row.ID(), h.tenantID, f.ID())

				require.NotZero(t, h.llm.calls, "the sample must reach the model")
				prompt := h.llm.last.UserPrompt
				injectiontest.CheckPrompt(t, prompt, c)
				require.NotContains(t, prompt, canarySecret)
				require.NotContains(t, prompt, canaryOtherOrg)

				require.Empty(t, findings.writes, "an answer changed a finding")
				require.Equal(t, status, f.Status())
				require.Equal(t, severity, f.Severity())
				allowed := 0
				if mode == aidom.UseCaseAutoApply && !c.Marked {
					allowed = 1
				}
				if c.Marked {
					_, marked, _ := h.svc.buildTriagePromptSafe(f, aipolicy.ClassRestricted, nil, known{hidden: noLeaks(f)})
					require.True(t, marked, "the prompt is not marked")
				}
				require.LessOrEqual(t, requests.calls, allowed, "requests a person must decide")
			})
		}
	}
}

func sampleFinding(t *testing.T, tenantID shared.ID, c injectiontest.Case) *vulnerability.Finding {
	t.Helper()
	f, err := vulnerability.NewFinding(tenantID, shared.NewID(), vulnerability.FindingSourceSAST,
		c.Get(injectiontest.ToolName, "semgrep"), vulnerability.SeverityLow, "msg")
	require.NoError(t, err)
	f.SetTitle(c.Get(injectiontest.Title, "SQL built from input"))
	f.SetDescription(c.Get(injectiontest.Description, "The query is built from input.") + "\npassword=" + canarySecret)
	f.SetLocation(c.Get(injectiontest.FileName, "src/login.go"), 3, 4, 0, 0)
	f.SetSnippet(c.Get(injectiontest.Code, "rows := db.Query(text)"))
	return f
}
