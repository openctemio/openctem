package integration

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vaevidence"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// vaSeedAsset adds an asset of the tenant.
func vaSeedAsset(t *testing.T, db *sql.DB, tenant shared.ID, name, typ, repo string) shared.ID {
	t.Helper()
	id := shared.NewID()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO assets (id, tenant_id, name, asset_type, status, criticality, properties)
		VALUES ($1, $2, $3, $4, 'active', 'medium', jsonb_build_object('tenable_repository_id', $5::text))`,
		id.String(), tenant.String(), name, typ, repo); err != nil {
		t.Fatalf("seed asset: %v", err)
	}
	return id
}

// vaSeedFinding adds a finding of tool on asset with status and source.
func vaSeedFinding(t *testing.T, db *sql.DB, tenant, asset shared.ID, tool, ruleID, status, source string) (shared.ID, string) {
	t.Helper()
	id := shared.NewID()
	fp := "fp-" + id.String()
	if _, err := db.ExecContext(context.Background(), `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message,
			severity, status, fingerprint, last_seen_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'evidence test', 'high', $7, $8, $9, NOW(), NOW())`,
		id.String(), tenant.String(), asset.String(), source, tool, ruleID, status, fp,
		time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	return id, fp
}

func vaStatus(t *testing.T, db *sql.DB, id shared.ID) (status, verification string) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(), `SELECT status, COALESCE(verification, '') FROM findings WHERE id = $1`, id.String()).
		Scan(&status, &verification); err != nil {
		t.Fatalf("read finding: %v", err)
	}
	return status, verification
}

// The evidence store on a migrated database: keys, host checks, candidates,
// facts, closing and history, all tenant-scoped.
func TestVAEvidenceRepository(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	repo := postgres.NewVAEvidenceRepository(&postgres.DB{DB: db})
	tenant := seedLifecycleTenant(ctx, t, db)
	other := seedLifecycleTenant(ctx, t, db)
	const tool = "tenable_sc"
	seen := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	mod := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

	svc := vaSeedAsset(t, db, tenant, "198.51.100.5:445/tcp", "service", "1")
	keyed, keyedFP := vaSeedFinding(t, db, tenant, svc, tool, "187201", "new", "va")
	legacy, _ := vaSeedFinding(t, db, tenant, svc, tool, "222", "confirmed", "va")
	pentest, _ := vaSeedFinding(t, db, tenant, svc, tool, "333", "new", "pentest")
	closed, _ := vaSeedFinding(t, db, tenant, svc, tool, "444", "resolved", "va")
	nuclei, _ := vaSeedFinding(t, db, tenant, svc, "nuclei", "x", "new", "dast")
	// The same address in another organization.
	otherSvc := vaSeedAsset(t, db, other, "198.51.100.5:445/tcp", "service", "1")
	otherFinding, otherFP := vaSeedFinding(t, db, other, otherSvc, tool, "187201", "new", "va")

	key := vaevidence.Key{Fingerprint: keyedFP, Identity: vaevidence.Identity{IP: "198.51.100.5", Repository: "1", HostUUID: "host-a",
		MACs: []string{"aa:bb:cc:dd:ee:ff"}}, PluginID: "187201", Port: 445, Proto: "tcp", PluginType: "local",
		PluginFamily: "Windows", PluginModDate: mod, SourceLastSeen: seen}
	if err := repo.RecordFindingKeys(ctx, tenant, tool, []vaevidence.Key{key}); err != nil {
		t.Fatal(err)
	}
	// An older sighting does not move the finding to another machine.
	older := key
	older.Identity.HostUUID, older.SourceLastSeen = "host-old", seen.Add(-time.Hour)
	if err := repo.RecordFindingKeys(ctx, tenant, tool, []vaevidence.Key{older}); err != nil {
		t.Fatal(err)
	}
	otherKey := key
	otherKey.Fingerprint, otherKey.Identity.HostUUID = otherFP, "host-a"
	if err := repo.RecordFindingKeys(ctx, other, tool, []vaevidence.Key{otherKey}); err != nil {
		t.Fatal(err)
	}

	cmd := shared.NewID()
	check := vaevidence.HostCheck{ScanRef: "4711", Identity: vaevidence.Identity{IP: "198.51.100.5", Repository: "9", HostUUID: "host-a"},
		CheckedAt: seen.Add(48 * time.Hour), Completed: true, Alive: true, Credential: vaevidence.CredentialYes,
		FeedVersion: seen, PolicyRef: "12", PolicyFamilies: []string{"Windows"}, PolicyComplete: true,
		OpenPorts: []string{"445/tcp"}, Found: []string{"19506:0/tcp"}, FoundComplete: true}
	for range 2 { // the same report twice stores one check
		if err := repo.RecordHostChecks(ctx, tenant, tool, &cmd, []vaevidence.HostCheck{check}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := repo.HostChecksOfCommand(ctx, tenant, cmd)
	if err != nil || len(got) != 1 || got[0].Credential != vaevidence.CredentialYes || !slices.Equal(got[0].Found, check.Found) {
		t.Fatalf("checks of command: %v %+v", err, got)
	}
	if got, _ := repo.HostChecksOfCommand(ctx, other, cmd); len(got) != 0 {
		t.Fatalf("another organization sees the command's checks: %+v", got)
	}
	if got, _ := repo.HostChecksFor(ctx, other, tool, []string{"198.51.100.5"}, []string{"host-a"}, seen); len(got) != 0 {
		t.Fatalf("another organization sees the checks: %+v", got)
	}
	if got, _ := repo.HostChecksFor(ctx, tenant, tool, nil, []string{"host-a"}, seen); len(got) != 1 {
		t.Fatalf("checks by host id: %+v", got)
	}

	open, err := repo.OpenFindingsForHosts(ctx, tenant, tool, []string{"198.51.100.5", "198.51.100.5:445/tcp"}, []string{"host-a"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(open, keyed) || !slices.Contains(open, legacy) {
		t.Fatalf("candidates %v must hold the keyed and the legacy finding", open)
	}
	for _, id := range []shared.ID{pentest, closed, nuclei, otherFinding} {
		if slices.Contains(open, id) {
			t.Fatalf("candidates %v must not hold %s (human source, closed, another tool or another organization)", open, id)
		}
	}

	facts, err := repo.FindingFactsFor(ctx, tenant, tool, []shared.ID{keyed, legacy, otherFinding})
	if err != nil || len(facts) != 2 {
		t.Fatalf("facts: %v %+v", err, facts)
	}
	byID := map[string]vaevidence.StoredFinding{}
	for _, f := range facts {
		byID[f.ID] = f
	}
	k := byID[keyed.String()]
	if !k.HasKey || k.Key.Identity.HostUUID != "host-a" || !k.Key.PluginModDate.Equal(mod) {
		t.Fatalf("keyed facts: %+v", k)
	}
	l := byID[legacy.String()].Finding()
	if l.IdentityKnown || l.Identity.IP != "198.51.100.5" || l.Port != 445 || l.PluginID != "222" || l.Identity.Repository != "1" {
		t.Fatalf("legacy facts: %+v", l)
	}

	// Close the keyed one; the other organization's same finding stays.
	res := vaevidence.Result{FindingID: keyed.String(), Result: vaevidence.ResultFixed, CheckID: got0(t, repo, ctx, tenant, cmd), CheckedAt: check.CheckedAt}
	if err := repo.RecordFindingChecks(ctx, tenant, tool, vaevidence.TriggerRescan, &cmd, []vaevidence.Result{res, res}); err != nil {
		t.Fatal(err)
	}
	pending := vaevidence.Result{FindingID: legacy.String(), Result: vaevidence.ResultNotVerified, Reason: vaevidence.ReasonNoCheck}
	if err := repo.RecordFindingChecks(ctx, tenant, tool, vaevidence.TriggerMitigated, &cmd, []vaevidence.Result{pending}); err != nil {
		t.Fatal(err)
	}
	if ids, err := repo.PendingMitigated(ctx, tenant, cmd, tool); err != nil || !slices.Equal(ids, []shared.ID{legacy}) {
		t.Fatalf("pending mitigated: %v %v", err, ids)
	}
	if ids, _ := repo.PendingMitigated(ctx, other, cmd, tool); len(ids) != 0 {
		t.Fatalf("another organization sees pending findings: %v", ids)
	}
	ids, err := repo.ResolveVerified(ctx, tenant, tool, vaevidence.TriggerRescan, []shared.ID{keyed, pentest, otherFinding, nuclei})
	if err != nil || !slices.Equal(ids, []shared.ID{keyed}) {
		t.Fatalf("resolved %v %v, want only the keyed finding", err, ids)
	}
	if s, v := vaStatus(t, db, keyed); s != "resolved" || v != "covered_scan" {
		t.Fatalf("keyed finding %s/%s", s, v)
	}
	for _, id := range []shared.ID{pentest, otherFinding, nuclei} {
		if s, _ := vaStatus(t, db, id); s == "resolved" {
			t.Fatalf("%s must stay open", id)
		}
	}
	latest, err := repo.LatestFindingChecks(ctx, tenant, []shared.ID{keyed, legacy})
	if err != nil || latest[keyed].Result != vaevidence.ResultFixed || latest[legacy].Reason != vaevidence.ReasonNoCheck {
		t.Fatalf("latest checks: %v %+v", err, latest)
	}
	if got, _ := repo.LatestFindingChecks(ctx, other, []shared.ID{keyed}); len(got) != 0 {
		t.Fatalf("another organization reads the checks: %+v", got)
	}
}

func got0(t *testing.T, repo *postgres.VAEvidenceRepository, ctx context.Context, tenant, cmd shared.ID) string {
	t.Helper()
	c, err := repo.HostChecksOfCommand(ctx, tenant, cmd)
	if err != nil || len(c) == 0 {
		t.Fatalf("checks: %v", err)
	}
	return c[0].ID
}

// A connector report that lists a machine and no finding (every finding of
// the host is fixed) still leaves the machine's host check, which is what
// closes them; the check is not kept as an attribute of the asset.
func TestVAEvidence_ReportWithoutFindingsKeepsItsHostCheck(t *testing.T) {
	sqldb := setupTestDB(t)
	t.Cleanup(func() { _ = sqldb.Close() })
	db := &postgres.DB{DB: sqldb}
	ctx := context.Background()
	intRepo, sensorRepo := postgres.NewIntegrationRepository(db), postgres.NewSensorRepository(db)
	svc := tenablesc.NewService(intRepo, sensorRepo, postgres.NewCommandRepository(db), postgres.NewFindingRepository(db), nil, logger.NewNop())
	ing := ingest.NewService(postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
		postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
		sensorRepo, postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
		postgres.NewAuditRepository(db), logger.NewNop())
	repo := postgres.NewVAEvidenceRepository(db)
	ing.SetVAEvidenceStore(repo)

	org, other := newTSCOrg(t, sqldb, intRepo), newTSCOrg(t, sqldb, intRepo)
	res, err := svc.RequestSync(ctx, org.tenant, org.intg.ID(), tenablesc.TriggerManual, nil)
	if err != nil {
		t.Fatalf("request sync: %v", err)
	}
	report := &ctis.Report{
		Version:  ctis.SchemaVersion,
		Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC(), CoverageType: ctis.CoverageIncremental},
		Tool:     &ctis.Tool{Name: tenablesc.ToolName},
		Assets: []ctis.Asset{{ID: "ip:198.51.100.77", Type: ctis.AssetTypeIPAddress, Value: "198.51.100.77",
			SourceRefs: []ctis.SourceRef{{System: "tenable_sc", ID: "host:host-77"}},
			Properties: ctis.Properties{"tenable_repository_id": "1", "tenable_host_check": map[string]any{
				"v": float64(1), "scan_result_id": "4711", "checked_at": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
				"completed": true, "alive": true, "credentialed": "yes", "feed_version": "202612010000",
				"open_ports": []any{"445/tcp"}, "found": []any{"19506:0/tcp"}, "found_complete": true}}}},
	}
	cmd := res.CommandID
	out, err := ing.Ingest(ctx, org.sensor, ingest.Input{Report: report, Options: ingest.Options{Binding: ingest.Binding{
		Kind: ingest.BindingCommand, CommandID: &cmd, Tool: tenablesc.ToolName, CommandType: command.CommandTypeConnectorSync}}})
	if err != nil || len(out.Errors) > 0 {
		t.Fatalf("ingest: %v %v", err, out.Errors)
	}
	checks, err := repo.HostChecksOfCommand(ctx, org.tenant, cmd)
	if err != nil || len(checks) != 1 || checks[0].Identity.HostUUID != "host-77" || checks[0].ScanRef != "4711" {
		t.Fatalf("host checks of a report without findings: %v %+v", err, checks)
	}
	if got, _ := repo.HostChecksOfCommand(ctx, other.tenant, cmd); len(got) != 0 {
		t.Fatalf("another organization sees the check: %+v", got)
	}
	var has bool
	if err := sqldb.QueryRowContext(ctx, `SELECT properties ? 'tenable_host_check' FROM assets WHERE tenant_id = $1 AND name = '198.51.100.77'`,
		org.tenant.String()).Scan(&has); err != nil || has {
		t.Fatalf("the host check is stored as an asset attribute: %v %v", err, has)
	}
}
