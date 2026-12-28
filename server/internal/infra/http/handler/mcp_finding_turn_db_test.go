package handler

// list_findings and get_finding say whose turn it is, and list_findings
// filters by it like the web list (docs/specs/reviewer-and-fixer.md R12).

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestMCPFindingTurn_DB(t *testing.T) {
	fx := newMCPPentestFixture(t)
	fx.vuln.SetDataScope(datascope.New(postgres.NewDataScopeRepository(&postgres.DB{DB: fx.raw}), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, logger.NewNop()))
	asset, check, fix := shared.NewID().String(), shared.NewID().String(), shared.NewID().String()
	fx.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, status) VALUES ($1, $2, 'turn.example.com', 'subdomain', 'active')`, asset, fx.tenant)
	fx.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		fx.users["tester"], fx.tenant, asset)
	for _, f := range []struct{ id, title, status string }{{check, "WAITS FOR A CHECK", "fix_applied"}, {fix, "WAITS FOR A FIX", "confirmed"}} {
		fx.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, severity, status, fingerprint)
			VALUES ($1, $2, $3, 'dast', 'tool', 'msg', $4, 'high', $5, $6)`, f.id, fx.tenant, asset, f.title, f.status, "fp-"+f.id)
	}
	t.Cleanup(func() {
		_, _ = fx.raw.ExecContext(context.Background(), `DELETE FROM findings WHERE id IN ($1, $2)`, check, fix)
	})

	out := fx.tool("tester", "list_findings", `{"turn":"check","source":"dast"}`)
	if !strings.Contains(out, "WAITS FOR A CHECK") || strings.Contains(out, "WAITS FOR A FIX") || !strings.Contains(out, `\"turn\":\"check\"`) {
		t.Errorf("turn=check: %s", out)
	}
	if out := fx.tool("tester", "get_finding", `{"finding_id":"`+fix+`"}`); !strings.Contains(out, `\"turn\":\"fix\"`) {
		t.Errorf("get_finding does not say the turn: %s", out)
	}
	fx.exec(`UPDATE findings SET reviewer_id = $1 WHERE id = $2`, fx.users["tester"], fix)
	if out := fx.tool("tester", "get_finding", `{"finding_id":"`+fix+`"}`); !strings.Contains(out, `\"reviewer\":{\"id\":\"`+fx.users["tester"]) {
		t.Errorf("get_finding does not name the reviewer: %s", out)
	}
	if out := fx.tool("tester", "list_findings", `{"turn":"fix","source":"dast"}`); !strings.Contains(out, `\"reviewer\":{\"id\":\"`+fx.users["tester"]) {
		t.Errorf("list_findings does not name the reviewer: %s", out)
	}
	if out := fx.tool("tester", "list_findings", `{"turn":"somebody"}`); !strings.Contains(out, "turn") || strings.Contains(out, "WAITS") {
		t.Errorf("an unknown turn: %s", out)
	}
}
