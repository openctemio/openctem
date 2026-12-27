package routes

// "Do not scan" says how to work on an asset, not that its findings do not
// matter (docs/architecture/out-of-scope.md): they stay in the lists with a
// label, and are counted, assigned, announced, reported and ticketed like any
// other. The deadline is held by TestSLAEscalation_DoNotScanKeepsRunning_DB,
// the scans that never saw the asset by
// TestCoverageStale_UnscannedAssetNeverCloses_DB.

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"testing"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	outboxapp "github.com/openctemio/openctem/server/internal/app/outbox"
	scopeapp "github.com/openctemio/openctem/server/internal/app/scope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketpolicy"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestDoNotScanStaysNormalWork(t *testing.T) {
	h := newGroupScopeHarness(t)
	ctx := context.Background()
	db := &postgres.DB{DB: h.db}
	repo := postgres.NewFindingRepository(db)
	tid := h.tenant.String()
	h.findings.SetAssetService(assetapp.NewAssetService(postgres.NewAssetRepository(db), logger.NewNop()))

	host, id := shared.NewID().String(), shared.NewID()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'fragile.example.com', 'domain')`, host, tid)
	h.exec(`INSERT INTO asset_owners (asset_id, user_id, ownership_type) VALUES ($1, $2, 'primary')`, host, h.memberA.String())
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, cve_id)
		VALUES ($1::uuid, $2, $3, 'dast', 'dns-tool', 'm', 'critical', $1::text, 'new', 'CVE-2025-2222')`, id.String(), tid, host)

	owner := flCaller{"owner", h.owner, true}
	stats := func() vulnerability.FindingStats {
		t.Helper()
		s, err := repo.GetStats(ctx, h.tenant, nil, vulnerability.FindingStatsFilter{})
		if err != nil {
			t.Fatal(err)
		}
		return *s
	}
	tickets := func() ticketpolicy.Preview {
		t.Helper()
		p, err := postgres.NewTicketCreatePolicyRepository(db).Preview(ctx, h.tenant, shared.NewID(), ticketpolicy.Default())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	report, ticketed := stats(), tickets()

	h.exec(`INSERT INTO scope_exclusions (tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, created_by, kind)
		VALUES ($1, 'domain', 'fragile.example.com', 'fragile', 'active', 'a', now(), 'r', 'do_not_scan')`, tid)
	effects := scopeapp.NewEffects(postgres.NewScopeEffectsRepository(db), nil, logger.NewNop())
	if res, err := effects.ReconcileTenant(ctx, h.tenant); err != nil || res.Assets.Out != 1 || res.Copies != 0 {
		t.Fatalf("pass: %+v (%v), want one asset marked and nothing hidden", res, err)
	}

	type row struct {
		ID              string `json:"id"`
		AssetOutOfScope bool   `json:"asset_out_of_scope"`
		Asset           struct {
			OutOfScopeKind string `json:"out_of_scope_kind"`
		} `json:"asset"`
	}
	labeled := func(where string, r row) {
		t.Helper()
		if r.ID != id.String() || r.AssetOutOfScope || r.Asset.OutOfScopeKind != "do_not_scan" {
			t.Errorf("%s: %+v, want the finding visible and labeled do_not_scan", where, r)
		}
	}
	t.Run("list, counts and page", func(t *testing.T) {
		_, total, body := h.listIDs(t, owner, "tool_name=dns-tool")
		var list struct {
			Data []row `json:"data"`
		}
		if err := json.Unmarshal([]byte(body), &list); err != nil || total != 1 || len(list.Data) != 1 {
			t.Fatalf("list: total %d (%v) %.300s", total, err, body)
		}
		labeled("list", list.Data[0])
		if _, total, _ := h.listIDs(t, owner, "tool_name=dns-tool&out_of_scope=only"); total != 0 {
			t.Errorf("%d findings said to be hidden, want none", total)
		}
		if n := h.statsTotal(t, owner, "tool_name=dns-tool"); n != 1 {
			t.Errorf("stats count %d, want 1", n)
		}
		_, _, body = h.listFindingsPath(t, owner, "/api/v1/findings/"+id.String())
		var one row
		if err := json.Unmarshal([]byte(body), &one); err != nil {
			t.Fatal(err)
		}
		labeled("page", one)
	})
	t.Run("reports", func(t *testing.T) {
		if now := stats(); now.Total != report.Total || now.OpenCount != report.OpenCount {
			t.Errorf("report figures %d open of %d, were %d of %d", now.OpenCount, now.Total, report.OpenCount, report.Total)
		}
	})
	t.Run("tickets", func(t *testing.T) {
		if now := tickets(); now.Last30DaysPass != ticketed.Last30DaysPass || now.Last30DaysPass == 0 {
			t.Errorf("the ticket policy lets %d through, was %d", now.Last30DaysPass, ticketed.Last30DaysPass)
		}
	})
	t.Run("assignment", func(t *testing.T) {
		status, body := h.do(h.owner, true, http.MethodPost, "/api/v1/findings/actions/assign-to-owners",
			map[string]any{"filter": map[string]any{"cve_ids": []string{"CVE-2025-2222"}}})
		if _, _, who := h.findingState(id); status != http.StatusOK || who != h.memberA.String() {
			t.Errorf("assigned to %q, want the asset's owner (%d %.300s)", who, status, body)
		}
	})
	t.Run("new-finding notice", func(t *testing.T) {
		h.vuln.SetOutboxService(h.db, outboxapp.NewService(postgres.NewOutboxRepository(db), postgres.NewOutboxEventRepository(db),
			postgres.NewIntegrationNotificationExtensionRepository(db, postgres.NewIntegrationRepository(db)),
			func(s string) (string, error) { return s, nil }, slog.New(slog.NewTextHandler(io.Discard, nil))))
		status, body := h.do(h.owner, true, http.MethodPost, "/api/v1/findings", map[string]any{
			"asset_id": host, "source": "manual", "tool_name": "manual", "message": "found by hand", "severity": "high"})
		var made row
		if err := json.Unmarshal([]byte(body), &made); err != nil || status != http.StatusCreated {
			t.Fatalf("create: %d (%v) %.300s", status, err, body)
		}
		if made.AssetOutOfScope {
			t.Error("the new finding is hidden")
		}
		if n := h.count(`SELECT count(*) FROM notification_outbox WHERE tenant_id = $1 AND event_type = 'new_finding' AND aggregate_id = $2`,
			tid, made.ID); n != 1 {
			t.Errorf("%d new-finding notices, want 1", n)
		}
	})
}
