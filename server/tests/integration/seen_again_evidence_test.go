package integration

// What brings an archived asset back into view (docs/specs/out-of-scope.md,
// R22): evidence that it is in use, never a mere listing. Every report here
// goes through the real ingest. Requires DATABASE_URL.

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/assetfreshness"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestSeenAgain_EvidenceOfUse(t *testing.T) {
	r := newV2RigWith(t, ingest.DefaultBlindingGuard(), func(svc *ingest.Service, db *postgres.DB) {
		svc.SetAssetsObservedCallback(assetfreshness.NewRecorder(postgres.NewAssetFreshnessRepository(db), logger.NewNop()).AssetsObserved)
		svc.SetVAEvidenceStore(postgres.NewVAEvidenceRepository(db))
	})
	ctx := context.Background()
	tn := r.newTenant("subfinder", "dnsx", "httpx", "inventory", "tenable_sc")
	tid := tn.tenant
	scopes := postgres.NewScopeEffectsRepository(&postgres.DB{DB: r.db})
	now := time.Now().UTC()
	const day = 24 * time.Hour

	// archived is an asset somebody archived ten days ago.
	archived := func(name, typ string) shared.ID {
		t.Helper()
		id := shared.NewID()
		if _, err := r.db.ExecContext(ctx, `INSERT INTO assets (id, tenant_id, name, asset_type, status, first_seen, last_seen)
			VALUES ($1, $2, $3, $4, 'archived', now() - interval '60 days', now() - interval '20 days')`,
			id.String(), tid.String(), name, typ); err != nil {
			t.Fatal(err)
		}
		if _, err := scopes.SyncAssetFlags(ctx, tid, 1000, true); err != nil {
			t.Fatal(err)
		}
		if _, err := r.db.ExecContext(ctx, `UPDATE assets SET hidden_since = now() - interval '10 days',
			out_of_scope_since = now() - interval '10 days' WHERE id = $1`, id.String()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	kind := func(id shared.ID) (k string) {
		t.Helper()
		if _, err := scopes.SyncAssetFlags(ctx, tid, 1000, true); err != nil {
			t.Fatal(err)
		}
		if err := r.db.QueryRowContext(ctx, `SELECT COALESCE(out_of_scope_kind, '') FROM assets WHERE id = $1`, id.String()).Scan(&k); err != nil {
			t.Fatal(err)
		}
		return k
	}
	lastSeen := func(id shared.ID) (at time.Time) {
		t.Helper()
		if err := r.db.QueryRowContext(ctx, `SELECT last_seen FROM assets WHERE id = $1`, id.String()).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	report := func(tool string, at time.Time, a ctis.Asset, f ...ctis.Finding) *ctis.Report {
		return &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: tool}, Assets: []ctis.Asset{a}, Findings: f,
			Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: at}}
	}
	ingestAs := func(agt *sensor.Sensor, rep *ctis.Report, opts ingest.Options) {
		t.Helper()
		out, err := r.svc.Ingest(ctx, agt, ingest.Input{Report: rep, CoverageType: ingest.CoverageTypePartial, Options: opts})
		if err != nil {
			t.Fatalf("ingest: %v", err)
		}
		if len(out.Errors) > 0 {
			t.Fatalf("ingest: %v", out.Errors)
		}
	}
	bySensor := func(rep *ctis.Report, target string) {
		t.Helper()
		ingestAs(&sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}, rep,
			ingest.Options{Binding: ingest.Binding{Kind: ingest.BindingCommand, Targets: []string{target}, Tool: rep.Tool.Name}})
	}
	byPlatform := func(rep *ctis.Report, opts ingest.Options) {
		t.Helper()
		ingestAs(&sensor.Sensor{TenantID: &tid, Status: sensor.SensorStatusActive}, rep, opts)
	}
	uploaded := func(rep *ctis.Report) {
		t.Helper()
		byPlatform(rep, ingest.Options{SourceKind: "import", SourceName: "import:file",
			Receipt: &ingestreceipt.Source{Kind: ingestreceipt.SourceUpload, Ref: shared.NewID().String()}})
	}
	name := func(v string) ctis.Asset { return ctis.Asset{ID: "a", Type: ctis.AssetTypeDomainName, Value: v} }
	finding := func(rule string, at *time.Time) ctis.Finding {
		return ctis.Finding{ID: rule, Type: ctis.FindingTypeVulnerability, Title: rule, RuleID: rule,
			Severity: ctis.SeverityHigh, AssetRef: "a", LastSeenAt: at}
	}

	t.Run("listed by passive sources every day for a week", func(t *testing.T) {
		const n = "listed.seen.example.com"
		id := archived(n, "subdomain")
		for d := 7; d >= 0; d-- {
			at := now.Add(-time.Duration(d) * day)
			bySensor(report("subfinder", at, name(n)), n)
			bySensor(report("dnsx", at, name(n)), n)
			if got := kind(id); got != "archived" {
				t.Fatalf("%d days ago: %q, want archived", d, got)
			}
		}
		if lastSeen(id).Before(now.Add(-time.Minute)) {
			t.Fatal("the listings did not reach the asset, the test proves nothing")
		}
	})

	t.Run("a repository in the code host's list", func(t *testing.T) {
		const n = "git.example.com/team/trial"
		id := archived(n, "repository")
		byPlatform(report("inventory", now, ctis.Asset{ID: "a", Type: ctis.AssetTypeRepository, Value: n}),
			ingest.Options{SourceKind: "integration", SourceName: "code host"})
		if lastSeen(id).Before(now.Add(-time.Minute)) {
			t.Fatal("the listing did not reach the repository, the test proves nothing")
		}
		if got := kind(id); got != "archived" {
			t.Fatalf("after the listing: %q, want archived", got)
		}
		if _, err := r.db.ExecContext(ctx, `INSERT INTO ci_runs (id, tenant_id, repository_asset_id, provider, issuer, repository, branch, is_default_branch, status)
			VALUES ($1, $2, $3, 'gitlab', 'https://git.example.com', $4, 'main', TRUE, 'evaluated')`,
			shared.NewID().String(), tid.String(), id.String(), n); err != nil {
			t.Fatal(err)
		}
		if got := kind(id); got != "archived_seen" {
			t.Fatalf("after a CI run: %q, want archived_seen", got)
		}
		// Old runs are cleaned up; the question stays until it is answered.
		if _, err := r.db.ExecContext(ctx, `DELETE FROM ci_runs WHERE repository_asset_id = $1`, id.String()); err != nil {
			t.Fatal(err)
		}
		if got := kind(id); got != "archived_seen" {
			t.Fatalf("after the run was cleaned up: %q, want archived_seen", got)
		}
	})

	old := now.Add(-30 * day)
	t.Run("an old file imported today", func(t *testing.T) {
		const n = "oldfile.seen.example.com"
		id := archived(n, "subdomain")
		uploaded(report("nessus", now, name(n), finding("rule-dated-finding", &old)))
		if got := kind(id); got != "archived" {
			t.Errorf("the finding's own date is old: %q, want archived", got)
		}
		const dated = "oldheader.seen.example.com"
		byHeader := archived(dated, "subdomain")
		uploaded(report("nessus", old, name(dated), finding("rule-dated-file", nil)))
		if got := kind(byHeader); got != "archived" {
			t.Errorf("the file's date is old: %q, want archived", got)
		}
		recent := now.Add(-time.Hour)
		uploaded(report("nessus", now, name(n), finding("rule-recent", &recent)))
		if got := kind(id); got != "archived_seen" {
			t.Errorf("a recent scan in a file: %q, want archived_seen", got)
		}
	})

	t.Run("a connected scanner listing an old finding again", func(t *testing.T) {
		const n = "connected.seen.example.com"
		id := archived(n, "subdomain")
		host := ctis.Asset{ID: "a", Type: ctis.AssetTypeHost, Value: n}
		synced := func(at *time.Time) {
			t.Helper()
			cmd := r.boundScanCommand(tn, "tenable_sc", n)
			ingestAs(&sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
				report("tenable_sc", now, host, finding("rule-connected", at)),
				ingest.Options{Binding: ingest.Binding{Kind: ingest.BindingCommand, CommandID: &cmd, Targets: []string{n},
					Tool: "tenable_sc", CommandType: command.CommandTypeConnectorSync}})
		}
		synced(&old)
		if got := kind(id); got != "archived" {
			t.Errorf("the scanner saw it before the archive: %q, want archived", got)
		}
		synced(&now)
		if got := kind(id); got != "archived_seen" {
			t.Errorf("the scanner saw it today: %q, want archived_seen", got)
		}
	})

	t.Run("a live web answer without a finding", func(t *testing.T) {
		const n = "answers.seen.example.com"
		id := archived(n, "subdomain")
		bySensor(report("httpx", now, name(n)), n)
		if got := kind(id); got != "archived_seen" {
			t.Errorf("%q, want archived_seen", got)
		}
	})
}
