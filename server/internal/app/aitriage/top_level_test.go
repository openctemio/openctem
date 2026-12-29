package aitriage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// perConnection answers the setting in force for the connection asked for, as
// tenantai.Service does.
type perConnection struct{ set aidom.UseCaseSetting }

func (p perConnection) UseCaseSetting(_ context.Context, _ shared.ID, _ aidom.UseCase, conn tenant.AIConnection) (aidom.UseCaseSetting, error) {
	return p.set.At(conn), nil
}

// markedSettings adds the platform's mark, which fakeAISettings leaves out.
type markedSettings struct {
	*fakeAISettings
	mark string
}

func (m markedSettings) Get(ctx context.Context, id shared.ID, d tenant.AISettings) (tenant.AISettings, error) {
	s, err := m.fakeAISettings.Get(ctx, id, d)
	s.Internal = tenant.AIInternalModel{Mark: m.mark, Platform: "p1"}
	return s, err
}

// The bytes the model gets: code goes only to the connection restricted was chosen
// for.
func TestAITriage_CodeGoesOnlyToTheChosenConnection(t *testing.T) {
	const snippet = "rows = db.query(sql_text)"
	own := tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: "openai_compatible", BaseURL: "https://ai.example.org/v1", ModelOverride: "m1"}
	platform := tenant.AISettings{Mode: tenant.AIModePlatform}
	chosen := func(s tenant.AISettings, mark string) *tenant.AITopLevel {
		return tenant.AIConnection{ID: map[bool]tenant.AIConnectionID{true: tenant.AIConnectionOwn, false: tenant.AIConnectionPlatform}[s.Mode == tenant.AIModeBYOK],
			Provider: s.Provider, BaseURL: s.BaseURL, Model: s.ModelOverride, Mark: mark}.ChosenTopLevel()
	}
	with := func(f func(*tenant.AISettings)) tenant.AISettings { s := own; f(&s); return s }
	for name, tc := range map[string]struct {
		now    tenant.AISettings
		mark   string
		chosen *tenant.AITopLevel
		want   bool
	}{
		"own, as chosen":            {own, "", chosen(own, ""), true},
		"own, another provider":     {with(func(s *tenant.AISettings) { s.Provider = "openai" }), "", chosen(own, ""), false},
		"own, another address":      {with(func(s *tenant.AISettings) { s.BaseURL = "https://b.example.org/v1" }), "", chosen(own, ""), false},
		"own, another model":        {with(func(s *tenant.AISettings) { s.ModelOverride = "m2" }), "", chosen(own, ""), false},
		"platform, chosen for own":  {platform, "", chosen(own, ""), false},
		"platform, never chosen":    {platform, "", nil, false},
		"platform, marked":          {platform, "mark-1", chosen(platform, "mark-1"), true},
		"platform, marked again":    {platform, "mark-2", chosen(platform, "mark-1"), false},
		"platform, mark removed":    {platform, "", chosen(platform, "mark-1"), false},
		"platform, kept":            {platform, "", &tenant.AITopLevel{Connection: tenant.AIConnectionPlatform, Kept: true, Platform: "p1"}, true},
		"platform, kept, new model": {platform, "", &tenant.AITopLevel{Connection: tenant.AIConnectionPlatform, Kept: true, Platform: "p0"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newEgressHarness(t)
			tc.now.EnabledAt, tc.now.EnabledBy = h.ai.s.EnabledAt, h.ai.s.EnabledBy
			h.ai.s = tc.now
			h.svc.SetAISettingsRepository(markedSettings{h.ai, tc.mark})
			set := withMode(aidom.UseCaseSuggest, aidom.DataClassRestricted)
			set.RestrictedFor = tc.chosen
			h.svc.SetUseCases(perConnection{set})
			f := h.finding(t, vulnerability.FindingSourceSAST, nil)
			f.SetSnippet(snippet)
			row := h.pendingRow(t, f)
			require.NoError(t, h.svc.ProcessTriage(context.Background(), row.ID(), h.tenantID, f.ID()))
			require.Contains(t, h.llm.last.UserPrompt, "SQL injection in the login form", "the question was asked")
			if tc.want {
				require.Contains(t, h.llm.last.UserPrompt, snippet)
			} else {
				require.NotContains(t, h.llm.last.UserPrompt+h.llm.last.SystemPrompt, "sql_text")
			}
		})
	}
}
