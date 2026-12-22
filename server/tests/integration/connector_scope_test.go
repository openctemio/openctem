package integration

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sourcescope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The configured scope of a connector, end to end with the connector's own
// output (testdata/tenablesc/connector_evidence_reports.json, copied from
// openctemio/connector-tenable testdata/tenablesc/evidence_reports.json,
// where the connector produces it against its Tenable.sc mock).

func loadConnectorEvidence(t *testing.T) map[string][]*ctis.Report {
	t.Helper()
	raw, err := os.ReadFile("testdata/tenablesc/connector_evidence_reports.json")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string][]*ctis.Report
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

type scopeRig struct {
	t       *testing.T
	db      *postgres.DB
	intg    *postgres.IntegrationRepository
	cmds    *postgres.CommandRepository
	scope   *postgres.ConnectorScopeRepository
	svc     *tenablesc.Service
	ing     *ingest.Service
	va      *postgres.VAEvidenceRepository
	lastInc []string
}

func newScopeRig(t *testing.T) *scopeRig {
	t.Helper()
	sqldb := setupTestDB(t)
	t.Cleanup(func() { _ = sqldb.Close() })
	db := &postgres.DB{DB: sqldb}
	sensors, findings := postgres.NewSensorRepository(db), postgres.NewFindingRepository(db)
	r := &scopeRig{t: t, db: db, intg: postgres.NewIntegrationRepository(db), cmds: postgres.NewCommandRepository(db),
		scope: postgres.NewConnectorScopeRepository(db), va: postgres.NewVAEvidenceRepository(db)}
	r.svc = tenablesc.NewService(r.intg, sensors, r.cmds, findings, nil, logger.NewNop())
	r.svc.SetSourceScopeStore(r.scope)
	r.ing = ingest.NewService(postgres.NewAssetRepository(db), findings, postgres.NewVulnerabilityRepository(db),
		postgres.NewComponentRepository(db), sensors, postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
		postgres.NewAuditRepository(db), logger.NewNop())
	r.ing.SetSourceScopeStage(r.scope)
	r.ing.SetVAEvidenceStore(r.va)
	return r
}

// sync runs one sync of org: the sensor sends reports, then completes with
// metadata. It returns the integration's state after it settled.
func (r *scopeRig) sync(org tscOrg, reports []*ctis.Report, metadata map[string]any) tenablesc.SyncState {
	r.t.Helper()
	ctx := context.Background()
	res, err := r.svc.RequestSync(ctx, org.tenant, org.intg.ID(), tenablesc.TriggerManual, nil)
	if err != nil {
		r.t.Fatalf("request sync: %v", err)
	}
	cmd, err := r.cmds.GetByTenantAndID(ctx, org.tenant, res.CommandID)
	if err != nil {
		r.t.Fatal(err)
	}
	var pay struct {
		Include []string `json:"include"`
	}
	_ = json.Unmarshal(cmd.Payload, &pay)
	r.lastInc = pay.Include
	id := res.CommandID
	for _, rep := range reports {
		r.ingest(org, id, command.CommandTypeConnectorSync, rep)
	}
	result, _ := json.Marshal(map[string]any{"status": "completed", "metadata": metadata})
	if _, err := r.db.ExecContext(ctx, `UPDATE commands SET status = 'completed', started_at = NOW() - interval '1 minute',
		completed_at = NOW(), result = $3 WHERE tenant_id = $1 AND id = $2`, org.tenant.String(), id.String(), result); err != nil {
		r.t.Fatal(err)
	}
	stored, err := r.intg.GetByTenantAndID(ctx, org.tenant, org.intg.ID())
	if err != nil {
		r.t.Fatal(err)
	}
	if _, err := r.svc.Reconcile(ctx, stored); err != nil {
		r.t.Fatalf("reconcile: %v", err)
	}
	return tenablesc.State(stored)
}

func (r *scopeRig) ingest(org tscOrg, cmd shared.ID, typ command.CommandType, rep *ctis.Report) {
	r.t.Helper()
	rep.Metadata.ID = ctis.NewReportID()
	out, err := r.ing.Ingest(context.Background(), org.sensor, ingest.Input{Report: rep, Options: ingest.Options{Binding: ingest.Binding{
		Kind: ingest.BindingCommand, CommandID: &cmd, Tool: tenablesc.ToolName, CommandType: typ}}})
	if err != nil || len(out.Errors) > 0 {
		r.t.Fatalf("ingest: %v %+v", err, out)
	}
}

// objects maps every stored object of org by kind and source id.
func (r *scopeRig) objects(org tscOrg) map[string]sourcescope.Stored {
	r.t.Helper()
	items, total, _, err := r.svc.SourceScope(context.Background(), org.tenant, org.intg.ID(), sourcescope.Filter{Limit: 100})
	if err != nil || total != len(items) {
		r.t.Fatalf("list: %v total %d of %d", err, total, len(items))
	}
	out := map[string]sourcescope.Stored{}
	for _, o := range items {
		out[o.Key()] = o
	}
	return out
}

func scopeReport(p sourcescope.Part) *ctis.Report {
	p.V = 1
	r := &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: tenablesc.ToolName},
		Metadata: ctis.ReportMetadata{GeneratedAt: time.Now().UTC(), CoverageType: ctis.CoverageIncremental}}
	r.Extensions.Set(ctis.OpenCTEMNamespace, "source_scope", p)
	return r
}

var scopeFeatures = map[string]any{"features": []string{"host_checks", "scope", "something_new"},
	"scope": map[string]any{"parts": 1, "other_scans": 3, "extra_repositories": 2}}

func TestConnectorScope_FromTheConnectorsOwnOutput(t *testing.T) {
	r := newScopeRig(t)
	org, other := newTSCOrg(t, r.db.DB, r.intg), newTSCOrg(t, r.db.DB, r.intg)

	// An older connector is never asked for what it would refuse.
	r.sync(org, nil, map[string]any{"tenable_version": "6.4.0"})
	if slices.Contains(r.lastInc, "scope") || slices.Contains(r.lastInc, "host_checks") {
		t.Fatalf("include %v before the connector named its features", r.lastInc)
	}
	r.sync(org, nil, map[string]any{"features": []string{"host_checks", "scope"}})
	st := r.sync(org, loadConnectorEvidence(t)["sync"], scopeFeatures)
	if !slices.Contains(r.lastInc, "scope") || !slices.Contains(r.lastInc, "host_checks") {
		t.Fatalf("include %v", r.lastInc)
	}
	if st.Scope == nil || st.Scope.Problem != "" || st.Scope.PulledAt == nil || st.Scope.Objects != 5 ||
		st.Scope.OtherScans != 3 || st.Scope.ExtraRepositories != 2 || !slices.Equal(st.Features, []string{"host_checks", "scope"}) {
		t.Fatalf("state %+v features %v", st.Scope, st.Features)
	}
	got := r.objects(org)
	scan, ok := got["scan:41"]
	if len(got) != 5 || !ok || scan.Name != "Weekly servers" || scan.RangeCount != 3 || scan.NameCount != 2 || !slices.Equal(scan.AssetListIDs, []string{"61", "62"}) {
		t.Fatalf("objects %+v", got)
	}
	ctx := context.Background()
	full, err := r.svc.SourceScopeObject(ctx, org.tenant, org.intg.ID(), shared.MustIDFromString(scan.ID))
	if err != nil || !slices.Contains(full.Ranges, "10.44.1.5-10.44.1.9") {
		t.Fatalf("object %+v %v", full, err)
	}
	// Another organization sees none of it, by its own connector or by the
	// first one's ids.
	if n := len(r.objects(other)); n != 0 {
		t.Fatalf("another organization has %d objects", n)
	}
	if _, _, _, err := r.svc.SourceScope(ctx, other.tenant, org.intg.ID(), sourcescope.Filter{Limit: 10}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another organization reads the list: %v", err)
	}
	for _, intg := range []shared.ID{org.intg.ID(), other.intg.ID()} {
		if _, err := r.svc.SourceScopeObject(ctx, other.tenant, intg, shared.MustIDFromString(scan.ID)); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("another organization reads the object: %v", err)
		}
	}
	if _, err := r.scope.Apply(ctx, other.tenant, org.intg.ID(), sourcescope.Scope{}, time.Now()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("another organization writes the scope: %v", err)
	}
	var staged int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM connector_scope_parts WHERE tenant_id = $1`, org.tenant.String()).Scan(&staged); err != nil || staged != 0 {
		t.Fatalf("%d parts left staged (%v)", staged, err)
	}

	// The host check of the machine with the mitigated row came along, and
	// the rescan that found nothing left proves the fix with its own.
	rescan := shared.NewID()
	for _, rep := range loadConnectorEvidence(t)["rescan"] {
		r.ingest(org, rescan, command.CommandTypeConnectorScan, rep)
	}
	checks, err := r.va.HostChecksOfCommand(ctx, org.tenant, rescan)
	if err != nil || len(checks) != 1 || !checks[0].FoundComplete || checks[0].Credential != "yes" || !slices.Contains(checks[0].OpenPorts, "443/tcp") {
		t.Fatalf("host checks of the rescan: %+v %v", checks, err)
	}
}

func TestConnectorScope_OnlyACompleteReadRemoves(t *testing.T) {
	r := newScopeRig(t)
	org := newTSCOrg(t, r.db.DB, r.intg)
	obj := func(kind, id string, incomplete bool, ranges ...string) sourcescope.Object {
		return sourcescope.Object{Kind: kind, SourceID: id, Name: kind + " " + id, Ranges: ranges, Incomplete: incomplete}
	}
	pull := func(parts ...sourcescope.Part) (tenablesc.SyncState, map[string]sourcescope.Stored) {
		var reports []*ctis.Report
		for _, p := range parts {
			reports = append(reports, scopeReport(p))
		}
		return r.sync(org, reports, scopeFeatures), r.objects(org)
	}
	_, got := pull(sourcescope.Part{Part: 1, Parts: 1, Objects: []sourcescope.Object{
		obj("scan", "1", false, "10.0.0.0/24"), obj("scan", "2", false, "10.0.1.0/24"), obj("asset_list", "9", false, "10.0.9.1", "10.0.9.2")}})
	if len(got) != 3 {
		t.Fatalf("objects %v", got)
	}

	// A part that never arrived: nothing changes, and the state says so.
	st, got := pull(sourcescope.Part{Part: 1, Parts: 2, Objects: []sourcescope.Object{obj("scan", "1", false, "10.7.0.0/24")}})
	if st.Scope.Problem != tenablesc.ScopeProblemIncomplete || st.Scope.PulledAt == nil || got["scan:1"].Ranges[0] != "10.0.0.0/24" || got["scan:2"].GoneAt != nil {
		t.Fatalf("a partial pull was applied: %+v %+v", st.Scope, got)
	}

	// The key can no longer read the scans: absent is unknown, not gone.
	st, got = pull(sourcescope.Part{Part: 1, Parts: 1, Objects: []sourcescope.Object{obj("asset_list", "9", true, "10.0.9.3")},
		Gaps: []sourcescope.Gap{{Kind: "scan", Reason: "forbidden"}}})
	if len(st.Scope.Gaps) != 1 || got["scan:1"].GoneAt != nil || got["scan:2"].GoneAt != nil {
		t.Fatalf("scans marked gone without being read: %+v", got)
	}
	if l := got["asset_list:9"]; l.RangeCount != 3 || !l.Incomplete {
		t.Fatalf("an incomplete read erased entries: %+v", l)
	}

	// A complete read without scan 2: gone, kept with its entries; back later.
	_, got = pull(sourcescope.Part{Part: 1, Parts: 1, Objects: []sourcescope.Object{obj("scan", "1", false, "10.0.0.0/24")}})
	if g := got["scan:2"]; g.GoneAt == nil || g.RangeCount != 1 || got["scan:1"].GoneAt != nil {
		t.Fatalf("scan 2 %+v", g)
	}
	_, got = pull(sourcescope.Part{Part: 1, Parts: 1, Objects: []sourcescope.Object{obj("scan", "1", false, "10.0.0.0/24"), obj("scan", "2", false, "10.0.1.0/24")}})
	if got["scan:2"].GoneAt != nil {
		t.Fatal("a returned scan stays gone")
	}
}

// Only a connector's own sync says what it is set to scan.
func TestConnectorScope_IgnoresOtherReports(t *testing.T) {
	r := newScopeRig(t)
	org := newTSCOrg(t, r.db.DB, r.intg)
	r.ingest(org, shared.NewID(), command.CommandTypeConnectorScan, scopeReport(sourcescope.Part{Part: 1, Parts: 1}))
	var n int
	if err := r.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM connector_scope_parts WHERE tenant_id = $1`, org.tenant.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a scan's report staged %d parts (%v)", n, err)
	}
}
