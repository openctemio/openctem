package integration

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Scenario 49 of docs/specs/ai-check-findings.md: a finding whose stored key
// lists several parameters and names none as its own is unclear, and only that.
func TestAICheck_WeakParameter(t *testing.T) {
	g := newCheckRig(t)
	for name, tc := range map[string]struct {
		key, place, param, want string
		unclear                 bool
	}{
		"several, none its own": {`{"kind":"dast","fields":[{"n":"params","v":"a,b"}]}`, "query", "b", "query:b", true},
		"several, one its own":  {`{"kind":"dast","fields":[{"n":"params","v":"a,b"},{"n":"parameter","v":"b"}]}`, "query", "b", "query:b", false},
		"one":                   {`{"kind":"dast","fields":[{"n":"params","v":"b"}]}`, "query", "b", "query:b", false},
		"another kind":          {`{"kind":"sast","fields":[{"n":"params","v":"a,b"}]}`, "query", "b", "query:b", false},
		"no parameter":          {`{"kind":"dast","fields":[{"n":"params","v":"a,b"}]}`, "", "", "", false},
		"no stored key":         {"", "body", "c", "body:c", false},
		"a key of another form": {`{"kind":"dast","fields":{"params":"a,b"}}`, "query", "b", "query:b", false},
		"no place":              {"", "", "d", ":d", false},
	} {
		t.Run(name, func(t *testing.T) {
			f := g.findings(1)[0]
			g.exec(`UPDATE findings SET identity_key = NULLIF($2, '')::jsonb WHERE id = $1`, f.String(), tc.key)
			g.exec(`INSERT INTO finding_web_locations (tenant_id, finding_id, param_location, param_name) VALUES ($1, $2, NULLIF($3, ''), NULLIF($4, ''))`,
				g.tenant.String(), f.String(), tc.place, tc.param)
			got, unclear, err := g.checks.WeakParameter(g.ctx, g.tenant, f)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
			require.Equal(t, tc.unclear, unclear)
		})
	}
	f := g.findings(1)[0]
	got, unclear, err := g.checks.WeakParameter(g.ctx, g.tenant, f)
	require.NoError(t, err)
	require.Empty(t, got, "not a web finding")
	require.False(t, unclear)
	g.exec(`INSERT INTO finding_web_locations (tenant_id, finding_id, param_name) VALUES ($1, $2, 'x')`, g.tenant.String(), f.String())
	got, _, err = g.checks.WeakParameter(g.ctx, shared.NewID(), f)
	require.NoError(t, err)
	require.Empty(t, got, "another organization")
}
