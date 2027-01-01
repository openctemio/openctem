package postgres

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Every figure over assets is the same whether or not the organization also
// has assets that are out of scope: two organizations with the same assets,
// one of them with a hidden copy of each and "do not scan" on the others, get equal answers from every read
// of the dashboards, the program and cycle metrics, the daily snapshot and
// the attack surface. A figure that counts a hidden asset, or leaves
// out one that only must not be scanned, differs.
func TestAssetFiguresLeaveOutOfScopeOut_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "asset_figures", "../../../migrations")
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	plain, hiding := shared.NewID(), shared.NewID()
	userID, vulnID := shared.NewID().String(), shared.NewID().String()
	mustExec(t, db, `INSERT INTO users (id, email, name) VALUES ($1, 'figures@example.com', 'Figures')`, userID)
	mustExec(t, db, `INSERT INTO vulnerabilities (id, cve_id, title) VALUES ($1, 'CVE-2026-0001', 'v')`, vulnID)
	for _, x := range []struct {
		tenant shared.ID
		hidden bool
	}{{plain, false}, {hiding, false}, {hiding, true}} {
		name, kind := "shown", any(nil)
		if x.hidden {
			name, kind = "hidden", "retired"
		} else {
			if x.tenant == hiding {
				kind = "do_not_scan" // counts as if it had no reason
			}
			mustExec(t, db, `INSERT INTO tenants (id, name, slug) VALUES ($1::uuid, 'fig', 'fig-' || $1::text)`, x.tenant.String())
		}
		// One asset of each type that a figure names, twice: exposed, critical,
		// a crown jewel, first seen yesterday, one of the two not seen lately.
		mustExec(t, db, `INSERT INTO assets (id, tenant_id, name, asset_type, sub_type, status, exposure, is_internet_accessible, criticality,
				is_crown_jewel, risk_score, first_seen, last_seen, created_at, exposure_changed_at, properties, out_of_scope_kind, out_of_scope_since)
			SELECT md5($1::text || $2 || t || g)::uuid, $1::uuid, $2 || g || '.' || t || '.example.com', t, '', 'active', 'public', true, 'critical',
				true, CASE WHEN $2 = 'hidden' THEN 95 ELSE 40 END, $3::timestamptz - interval '1 day', $3::timestamptz - (g * interval '20 days'),
				$3::timestamptz - interval '1 day', $3::timestamptz - interval '12 hours',
				jsonb_build_object('mfa_enabled', 'true', 'edr_enabled', 'true', 'not_after', to_char($3::timestamptz + interval '5 days', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')),
				$4::text, CASE WHEN $4::text IS NOT NULL THEN now() END
			FROM unnest(ARRAY['domain','subdomain','ip_address','service','certificate','repository','host','application']) t, generate_series(1, 2) g`,
			x.tenant.String(), name, now, kind)
		// One open and one fixed finding per asset. Findings of hidden assets
		// carry the copied state, as in production, and would come first in
		// every ranking.
		mustExec(t, db, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, title, message, severity, status, resolved_at,
				priority_class, epss_score, sla_status, is_regression, last_reopened_at, vulnerability_id, cvss_score, metadata, fingerprint, first_detected_at, created_at)
			SELECT md5(st || a.id)::uuid, a.tenant_id, a.id, 'dast', 'tool', a.name, 'm', CASE WHEN $3 THEN 'critical' ELSE 'high' END, st,
				CASE WHEN st = 'resolved' THEN $2::timestamptz - interval '1 hour' END,
				CASE WHEN $3 THEN 'P0' ELSE 'P1' END, n / 100.0 + CASE WHEN $3 THEN 0.5 ELSE 0 END, CASE WHEN $3 THEN 'overdue' ELSE 'on_track' END,
				$3, CASE WHEN $3 THEN $2::timestamptz END, $4, CASE WHEN $3 THEN 9 ELSE 5 END,
				CASE WHEN $3 THEN '{"a": 1}'::jsonb ELSE '{}'::jsonb END, 'fig-' || st || a.id,
				$2::timestamptz - (n + CASE WHEN $3 THEN 1 ELSE 30 END) * interval '1 minute' - interval '1 hour',
				$2::timestamptz - (n + CASE WHEN $3 THEN 1 ELSE 30 END) * interval '1 minute' - interval '1 hour'
			FROM (SELECT a.*, row_number() OVER (ORDER BY name) AS n FROM assets a
				WHERE a.tenant_id = $1 AND out_of_scope_hides(a.out_of_scope_kind) = $3) a, unnest(ARRAY['new', 'resolved']) st`,
			x.tenant.String(), now, x.hidden, vulnID)
		mustExec(t, db, `INSERT INTO priority_class_audit_log (tenant_id, finding_id, previous_class, new_class, reason, source, created_at)
			SELECT f.tenant_id, f.id, 'P2', f.priority_class, 'test', 'rule', $2::timestamptz - interval '1 hour'
			FROM findings f JOIN assets a ON a.id = f.asset_id WHERE f.tenant_id = $1 AND out_of_scope_hides(a.out_of_scope_kind) = $3`,
			x.tenant.String(), now, x.hidden)
		// Every asset has a check that never succeeded: uncovered.
		mustExec(t, db, `INSERT INTO asset_coverage (tenant_id, asset_id, capability, state, last_outcome, last_attempt_at)
			SELECT tenant_id, id, 'vuln.nuclei', 'failed', 'timeout', $2::timestamptz - interval '2 hours'
			FROM assets WHERE tenant_id = $1 AND out_of_scope_hides(out_of_scope_kind) = $3`, x.tenant.String(), now, x.hidden)
	}
	mustExec(t, db, `UPDATE findings f SET asset_out_of_scope = out_of_scope_hides(a.out_of_scope_kind) FROM assets a WHERE a.id = f.asset_id`)
	cycles := map[shared.ID]shared.ID{plain: shared.NewID(), hiding: shared.NewID()}
	for _, tenant := range []shared.ID{plain, hiding} {
		mustExec(t, db, `INSERT INTO ctem_cycles (id, tenant_id, name, status, start_date, end_date, created_by, activated_at)
			VALUES ($1, $2, 'c', 'active', $3::date - 7, $3::date + 7, $4, $3::timestamptz - interval '7 days')`,
			cycles[tenant].String(), tenant.String(), now, userID)
		mustExec(t, db, `SELECT dash_recompute_asset(tenant_id, id) FROM assets WHERE tenant_id = $1`, tenant.String())
	}
	var hidden int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM assets WHERE tenant_id = $1 AND out_of_scope_hides(out_of_scope_kind)`, hiding.String()).Scan(&hidden); err != nil || hidden != 16 {
		t.Fatalf("hidden assets: %d (%v), want 16", hidden, err)
	}

	// The two organizations have the same rows under other ids, and a figure
	// that reads the clock moves between the two calls: ids are compared by
	// the asset's name, hours and days to one decimal.
	names := []string{plain.String(), "tenant", hiding.String(), "tenant",
		cycles[plain].String(), "cycle", cycles[hiding].String(), "cycle"}
	rows, err := db.QueryContext(ctx, `SELECT id::text, name FROM assets UNION ALL
		SELECT f.id::text, f.status || ' finding of ' || a.name FROM findings f JOIN assets a ON a.id = f.asset_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			t.Fatal(err)
		}
		names = append(names, id, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	named, decimals := strings.NewReplacer(names...), regexp.MustCompile(`(\d\.\d)\d+`)
	comparable := func(raw string) string { return decimals.ReplaceAllString(named.Replace(raw), "$1") }

	pg := &DB{DB: db}
	dash, widgets, assets := NewDashboardRepository(db), NewDashboardWidgetRepository(pg), NewAssetRepository(pg)
	page := pagination.Pagination{Page: 1, PerPage: 100}
	type read = func(tenant shared.ID) (any, error)
	scope := func(tenant shared.ID) dashboard.ReadScope { return dashboard.ReadScope{TenantID: tenant} }
	filter := func(tenant shared.ID) asset.Filter {
		id := tenant.String()
		return asset.Filter{TenantID: &id}.WithInScope()
	}
	for name, f := range map[string]read{
		"dashboard stats": func(id shared.ID) (any, error) {
			s, err := dash.GetAllStats(ctx, id, nil)
			if err == nil && s.Findings.Open != nil {
				s.Findings.Open.OutOfScope = 0 // counts what is left out, on purpose
			}
			return s, err
		},
		"repository stats": func(id shared.ID) (any, error) { return dash.GetRepositoryStats(ctx, id) },
		"data quality":     func(id shared.ID) (any, error) { return dash.GetDataQualityScorecard(ctx, id, nil) },
		"process metrics":  func(id shared.ID) (any, error) { return dash.GetProcessMetrics(ctx, id, nil, 90) },
		"program metrics":  func(id shared.ID) (any, error) { return dash.GetProgramMetrics(ctx, id, 30) },
		"crown jewels":     func(id shared.ID) (any, error) { return widgets.CrownJewels(ctx, scope(id), []string{"P0", "P1"}) },
		"discovery":        func(id shared.ID) (any, error) { return widgets.Discovery(ctx, scope(id), now.Add(-time.Hour)) },
		"uncovered causes": func(id shared.ID) (any, error) { return widgets.UncoveredCauses(ctx, scope(id), now.Add(-time.Hour)) },
		"new assets": func(id shared.ID) (any, error) {
			return widgets.NewAssets(ctx, scope(id), now.AddDate(0, 0, -7), now.AddDate(0, 0, -14))
		},
		"certificate expiry":   func(id shared.ID) (any, error) { return widgets.CertificateExpiry(ctx, scope(id), now) },
		"attack surface":       func(id shared.ID) (any, error) { return NewEASMSummaryRepository(pg).Summary(ctx, id, nil, now, 5) },
		"attack surface score": func(id shared.ID) (any, error) { return NewEASMPostureRepository(pg).Rebuild(ctx, id) },
		"scoping summary":      func(id shared.ID) (any, error) { return NewScopingSummaryRepository(pg).GetSummary(ctx, id, nil) },
		"inventory total":      func(id shared.ID) (any, error) { return NewProviderAddressMoveRepository(pg).InventoryCount(ctx, id) },
		"assets by type":       func(id shared.ID) (any, error) { return assets.GetAssetTypeBreakdown(ctx, id, nil, nil) },
		"average risk":         func(id shared.ID) (any, error) { return assets.GetAverageRiskScore(ctx, id, nil, nil) },
		"asset count":          func(id shared.ID) (any, error) { return assets.Count(ctx, filter(id)) },
		"asset list": func(id shared.ID) (any, error) {
			r, err := assets.List(ctx, filter(id), asset.NewListOptions(), page)
			return r.Total, err
		},
		"attack path scores": func(id shared.ID) (any, error) {
			return attack.NewSurfaceService(assets, NewAssetRelationshipRepository(pg), logger.NewNop()).GetAttackPathScores(ctx, id)
		},
		"executive summary": func(id shared.ID) (any, error) {
			s, err := dash.GetExecutiveSummary(ctx, id, nil, nil, 30)
			if err == nil {
				s.OutOfScopeOpen, s.OutOfScopeCritical = 0, 0 // the line that says what is left out
				if s.Open != nil {
					s.Open.OutOfScope = 0
				}
			}
			return s, err
		},
		"cycle metrics": func(id shared.ID) (any, error) {
			return NewCTEMCycleMetricsRepository(pg).Compute(ctx, id, cycles[id])
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got [2]string
			for i, id := range []shared.ID{plain, hiding} {
				v, err := f(id)
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				got[i] = comparable(string(raw))
			}
			if got[0] == "{}" || got[0] == "null" || got[0] == "0" || got[0] == "[]" {
				t.Fatalf("nothing measured: %s", got[0])
			}
			if got[0] != got[1] {
				t.Errorf("hidden assets change the figure\nwithout: %.4000s\nwith:    %.4000s", got[0], got[1])
			}
		})
	}
}
