package integration

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// docs/specs/ai-question-results.md R9: equal findings have one answer, given about
// one of them. Somebody who may open only another one reads the answer, and nothing
// that says about which asset it was given: no quote and no name.
func TestAICheck_ASharedAnswerNamesNoOtherAsset(t *testing.T) {
	const name, renamed = "hr-db01.example.com", "payroll.example.com"
	g := newGroupRig(t)
	few := g.who
	g.exec(`UPDATE assets SET name = $2 WHERE id = $1`, g.assetB.String(), renamed)
	in := func(asset shared.ID) shared.ID { return g.findingIn(g.tenant, asset, "new", "critical", nil) }
	asked, twin, other, sibling := in(g.assetB), in(g.assetA), in(g.assetB), in(g.assetA)
	check := g.answered(aicheck.LikelyFalsePositive, same, asked, twin, other, sibling)
	g.oneQuestion(check, asked, twin, other, sibling)
	run := g.answeredRun(asked)
	g.exec(`INSERT INTO ai_triage_verdicts (tenant_id, run_id, verdict, reasons, missing, asked_as)
		VALUES ($1, $2, 'likely_false_positive', $3, $4, $5)`, g.tenant.String(), run,
		`[{"text":"The page is not there","quote":"Host: `+name+` 404","field":"response"},{"text":"`+renamed+` is a test system","quote":"x.`+renamed+`","field":"response"}]`,
		`["the log of `+name+`","the log of db.`+renamed+`"]`, name)
	g.exec(`UPDATE ai_check_findings SET run_id = $2 WHERE check_id = $1`, check.String(), run)

	// Everything a reader can get, as text.
	read := func(scope *shared.DataScope, finding shared.ID) string {
		var all []any
		add := func(v ...any) { all = append(all, v...) }
		groups, err := g.checks.Groups(g.ctx, g.tenant, check, few, scope, "", "", 100, 0)
		require.NoError(t, err)
		add(groups)
		for _, x := range groups {
			group, findings, err := g.checks.Group(g.ctx, g.tenant, check, few, scope, x.Key)
			require.NoError(t, err)
			add(group, findings)
		}
		single, _, err := g.checks.OneByOne(g.ctx, g.tenant, check, few, scope, 100, 0)
		require.NoError(t, err)
		add(single)
		o, err := g.checks.Open(g.ctx, g.tenant, check, finding, few, scope)
		require.NoError(t, err)
		add(o)
		_, err = g.checks.Export(g.ctx, g.tenant, check, few, scope, func(e aicheck.Exported) error { add(e); return nil })
		require.NoError(t, err)
		out, err := json.Marshal(all)
		require.NoError(t, err)
		return string(out)
	}
	onlyA := &shared.DataScope{TenantID: g.tenant, UserID: few}
	g.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, few.String(), g.tenant.String(), g.assetA.String())
	text := read(onlyA, twin)
	require.Contains(t, text, "The page is not there")
	require.Contains(t, text, "Host: "+aicheck.ThisAsset+" 404")
	for _, secret := range []string{"hr-db01", "payroll", asked.String(), other.String()} {
		require.NotContains(t, text, secret)
	}
	o, err := g.checks.Open(g.ctx, g.tenant, check, twin, few, onlyA)
	require.NoError(t, err)
	require.Equal(t, []aicheck.Reason{{Text: "The page is not there", Quote: "Host: " + aicheck.ThisAsset + " 404", Field: "response"},
		{Text: aicheck.ThisAsset + " is a test system", Field: "response"}}, o.Reasons, "a quote that may still tell the name is left out")
	require.Equal(t, []string{"the log of " + aicheck.ThisAsset}, o.Missing)
	require.Equal(t, 2, o.Together, "only what the reader may open is counted")

	// At the finding it was given about, and at the others of that asset, it stands
	// as it was given.
	for _, f := range []shared.ID{asked, other} {
		o, err := g.checks.Open(g.ctx, g.tenant, check, f, few, nil)
		require.NoError(t, err)
		require.Equal(t, "Host: "+name+" 404", o.Reasons[0].Quote)
		require.Len(t, o.Reasons, 2)
		require.Equal(t, 4, o.Together)
	}
}
