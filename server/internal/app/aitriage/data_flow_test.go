package aitriage

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// docs/specs/ai-triage-facts.md

const elsewhere = "return String(v).trim()"

type fakeFlows struct {
	tenant shared.ID
	code   string
	err    error
	reads  int
}

func (r *fakeFlows) GetDataFlowsWithLocations(_ context.Context, tenantID, findingID shared.ID) ([]*vulnerability.FindingDataFlow, map[string][]*vulnerability.FindingFlowLocation, error) {
	r.reads++
	if r.err != nil || tenantID != r.tenant {
		return nil, nil, r.err
	}
	id := shared.NewID()
	return []*vulnerability.FindingDataFlow{vulnerability.ReconstituteFindingDataFlow(vulnerability.FindingDataFlowData{ID: id, FindingID: findingID})},
		map[string][]*vulnerability.FindingFlowLocation{id.String(): {vulnerability.ReconstituteFindingFlowLocation(vulnerability.FindingFlowLocationData{
			ID: shared.NewID(), DataFlowID: id, LocationType: "sink", FilePath: "lib/input.js", StartLine: 5,
			ContextSnippet: "function sanitizeInput(v) {\n  " + r.code + "\n}", ContextStartLine: 4})}}, nil
}

func flowRig(t *testing.T, model *scripted, flows *fakeFlows) *questionRig {
	r := newQuestionRig(t, vulnerability.SeverityLow, model, webEvidence(true))
	f, err := vulnerability.NewFinding(r.tenantID, shared.NewID(), vulnerability.FindingSourceSAST, "tool", vulnerability.SeverityLow, "Query built from input")
	require.NoError(t, err)
	f.SetHasDataFlow(true)
	r.findings[f.ID()], r.f = f, f
	r.row = r.pendingRow(t, f)
	require.NoError(t, r.row.MarkProcessing())
	flows.tenant = r.tenantID
	r.svc.SetDataFlows(flows)
	return r
}

func TestDataFlow_InTheQuestionOfACheck(t *testing.T) {
	r := flowRig(t, &scripted{says: []string{says("likely_false_positive", elsewhere)}}, &fakeFlows{code: elsewhere})
	require.NoError(t, r.ask(t))
	require.Contains(t, r.model.got[0].UserPrompt, elsewhere)
	got := r.kept.all[r.row.ID()]
	require.Equal(t, aicheck.LikelyFalsePositive, got.Verdict)
	require.Equal(t, string(aipolicy.FieldFindingFlow), got.Reasons[0].Field)
}

// "There is none" and "could not look" are not the same.
func TestDataFlow_NotReadableEndsTheQuestion(t *testing.T) {
	flows := &fakeFlows{err: errors.New("away")}
	r := flowRig(t, &scripted{says: []string{says("real", elsewhere)}}, flows)
	_ = r.ask(t)
	require.Empty(t, r.model.got)
	require.Empty(t, r.kept.all)
	_, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{r.f.ID()})
	require.Error(t, err)

	h := newEgressHarness(t)
	h.svc.SetDataFlows(flows)
	f := h.finding(t, vulnerability.FindingSourceSAST, nil)
	f.SetHasDataFlow(true)
	row := h.pendingRow(t, f)
	_ = h.svc.ProcessTriage(t.Context(), row.ID(), h.tenantID, f.ID())
	require.Empty(t, h.llm.last.UserPrompt)
}

func TestDataFlow_AnotherOneIsAnotherQuestion(t *testing.T) {
	flows := &fakeFlows{code: elsewhere}
	r := flowRig(t, &scripted{}, flows)
	describe := func(id shared.ID) aicheck.Item {
		items, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{id})
		require.NoError(t, err)
		return items[0]
	}
	before := describe(r.f.ID())
	require.Equal(t, before.Input, describe(r.f.ID()).Input)
	flows.code = "return quote(v)"
	after := describe(r.f.ID())
	require.NotEqual(t, before.Input, after.Input)
	require.NotEqual(t, before.Key, after.Key, "answered together only with the same data flow")
}

// The analysis of a press gets the same, within the data class.
func TestDataFlow_InTheAnalysis(t *testing.T) {
	for _, class := range []string{"restricted", ""} {
		h := newEgressHarness(t)
		ceilingOf(h, class)
		h.svc.SetDataFlows(&fakeFlows{tenant: h.tenantID, code: elsewhere})
		f := h.finding(t, vulnerability.FindingSourceSAST, nil)
		f.SetHasDataFlow(true)
		analyze(t, h, f)
		if class == "" {
			require.NotContains(t, h.llm.last.UserPrompt, "data flow")
			require.NotContains(t, h.llm.last.UserPrompt, elsewhere)
			continue
		}
		require.Contains(t, h.llm.last.UserPrompt, elsewhere)
		require.Regexp(t, `Code of step 1, lines 4 to 6\*\*: <untrusted-`, h.llm.last.UserPrompt)
	}
}

// Nothing is looked up for a finding without one, and never for a leaked secret.
func TestDataFlow_ReadOnlyWhenThereIsOne(t *testing.T) {
	flows := &fakeFlows{code: elsewhere}
	r := flowRig(t, &scripted{}, flows)
	r.f.SetHasDataFlow(false)
	_, err := r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{r.f.ID()})
	require.NoError(t, err)
	r.f.SetHasDataFlow(true)
	r.f.SetFindingType(vulnerability.FindingTypeSecret)
	_, err = r.svc.DescribeForCheck(t.Context(), r.tenantID, []shared.ID{r.f.ID()})
	require.NoError(t, err)
	require.Zero(t, flows.reads)
}
