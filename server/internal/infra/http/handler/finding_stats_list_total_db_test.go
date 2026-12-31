package handler

// A connected person asks "how many" and then lists them: finding_stats and
// list_findings with no filter count the same findings, and what that leaves
// out is counted apart.

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"testing"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestFindingStats_AndTheListCountTheSame_DB(t *testing.T) {
	fx := newAssistantParityFixture(t)
	var assetA string
	if err := fx.raw.QueryRowContext(context.Background(),
		`SELECT asset_id FROM findings WHERE tenant_id = $1 AND id = $2`, fx.tenant, fx.inScope).Scan(&assetA); err != nil {
		t.Fatalf("asset of the fixture finding: %v", err)
	}
	// Beside the one open high finding the member reaches: one more open, two
	// informational, one compliance check and one resolved.
	for _, f := range []struct{ severity, status, practice string }{
		{"low", "new", "other"}, {"info", "new", "other"}, {"none", "confirmed", "other"},
		{"high", "new", "compliance"}, {"high", "resolved", "other"},
	} {
		id := shared.NewID().String()
		if _, err := fx.raw.ExecContext(context.Background(),
			`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, status, practice, fingerprint)
			 VALUES ($1, $2, $3, 'sast', 'asp', 'seeded', $4, $5, $6, $7)`,
			id, fx.tenant, assetA, f.severity, f.status, f.practice, "same-"+id); err != nil {
			t.Fatalf("seed %s %s: %v", f.severity, f.status, err)
		}
	}
	ctx := context.WithValue(fx.session("member", "findings:read"), middleware.MCPPrincipalKey,
		&mcpoauthapp.Principal{GrantID: "g1", TenantID: fx.tenant, UserID: fx.users["member"]})
	answer := func(out any, err error) (got struct {
		statsAnswer
		Say string `json:"say"`
	}) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("answer %s: %v", body, err)
		}
		if strings.Contains(string(body), consoleListField) {
			t.Errorf("the console's query reached the model: %s", body)
		}
		return got
	}

	list := answer(fx.mcp.toolListFindings(ctx, fx.tenant, json.RawMessage(`{}`)))
	stats := answer(fx.mcp.toolFindingStats(ctx, fx.tenant, nil))
	if list.Total != 2 || stats.Open != list.Total {
		t.Errorf("finding_stats open %d, list_findings total %d, want 2 and 2", stats.Open, list.Total)
	}
	want := map[string]int64{"informational": 2, "compliance_checks": 1}
	if !maps.Equal(stats.LeftOut, want) {
		t.Errorf("finding_stats left_out = %v, want %v", stats.LeftOut, want)
	}
	if stats.Say != "2 open. Not counted: 2 informational, 1 from compliance checks." {
		t.Errorf("say %q", stats.Say)
	}
}
