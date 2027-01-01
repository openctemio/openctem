package postgres

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/retest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vaevidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The closing statements of docs/specs/closing-with-several-tools.md that the
// end-to-end tests do not reach: hosts, uploads, connector evidence, a
// renamed tool, a tool without a record.

// sees gives the finding a source record of each tool.
func (f *coverageFixture) sees(t *testing.T, id shared.ID, channel string, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		f.exec(t, `INSERT INTO finding_source_records (tenant_id, finding_id, channel, tool, first_seen_at, last_seen_at)
			VALUES ($1, $2, $3, $4, NOW() - interval '3 days', NOW() - interval '2 days')`, f.tenant, id, channel, tool)
	}
}

func (f *coverageFixture) sighted(t *testing.T, id, cmd shared.ID, channel, tool string) {
	t.Helper()
	f.exec(t, `INSERT INTO finding_sightings (tenant_id, finding_id, channel, tool, first_seen_at, last_seen_at, last_command_id)
		VALUES ($1, $2, $3, $4, NOW() - interval '3 days', NOW() - interval '2 days', NULLIF($5, '00000000-0000-0000-0000-000000000000')::uuid)`,
		f.tenant, id, channel, tool, cmd)
}

func (f *coverageFixture) liveTools(t *testing.T, id shared.ID) (tools string) {
	t.Helper()
	if err := f.db.QueryRowContext(context.Background(), `SELECT COALESCE(string_agg(tool, ',' ORDER BY tool), '') FROM finding_source_records
		WHERE finding_id = $1 AND stale_at IS NULL`, id.String()).Scan(&tools); err != nil {
		t.Fatal(err)
	}
	return tools
}

func (f *coverageFixture) othersSee(t *testing.T, tenant shared.ID, tool string, mark bool, id shared.ID) bool {
	t.Helper()
	kept, err := NewFindingRepository(&DB{DB: f.db}).KeepWhatOtherToolsSee(context.Background(), tenant, tool, []shared.ID{id}, mark)
	if err != nil {
		t.Fatal(err)
	}
	return slices.Contains(kept, id)
}

func TestSeveralTools_WhoStillSeesAFinding(t *testing.T) {
	f := newCoverageFixture(t)
	other := seedTestTenant(context.Background(), t, f.db)

	both := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, both, "scan", "nuclei", "zap")
	if !f.othersSee(t, f.tenant, "nuclei", false, both) || f.liveTools(t, both) != "nuclei,zap" {
		t.Fatal("a look without a mark changed a record or missed the other tool")
	}
	if f.othersSee(t, other, "nuclei", true, both) || f.liveTools(t, both) != "nuclei,zap" {
		t.Fatal("another organization's run reached the finding")
	}
	if !f.othersSee(t, f.tenant, "NUCLEI", true, both) || f.liveTools(t, both) != "zap" {
		t.Fatalf("live records %q, want zap only", f.liveTools(t, both))
	}
	if f.othersSee(t, f.tenant, "zap", true, both) || f.liveTools(t, both) != "zap" {
		t.Fatal("the last tool was not free to close it")
	}

	renamed := f.finding(t, f.host, "gitleaks", "x", nil)
	f.sees(t, renamed, "scan", "gitleaks", "betterleaks")
	if f.othersSee(t, f.tenant, "betterleaks", true, renamed) {
		t.Fatal("the old name of the same tool kept the finding open")
	}

	// The tool that saw it last has no record (scenario: a record write failed).
	unknown := f.finding(t, f.host, "zap", "x", nil)
	f.sees(t, unknown, "scan", "nuclei")
	if !f.othersSee(t, f.tenant, "nuclei", true, unknown) {
		t.Fatal("a tool without a record was read as not seeing the finding")
	}

	synced := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, synced, "connector", "nuclei", "edge:zap")
	if f.othersSee(t, f.tenant, "nuclei", true, synced) {
		t.Fatal("a copy from an external sync counted as a tool")
	}
}

// A finding without any record: the ingest of a second tool first records the
// earlier one (scenarios 14 and 15).
func TestSeveralTools_FirstRecordKeepsTheEarlierTool(t *testing.T) {
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	other := seedTestTenant(context.Background(), t, f.db)
	for _, tc := range []struct {
		name, first, last, reports, want, setup string
	}{
		{name: "from its last sighting", first: "nuclei", last: "nmap", reports: "zap", want: "nmap,zap"},
		{name: "from the finding", first: "nuclei", reports: "zap", want: "nuclei,zap"},
		{name: "the same tool", first: "nuclei", last: "nuclei", reports: "Nuclei", want: "Nuclei"},
		{name: "a renamed tool", first: "gitleaks", last: "gitleaks", reports: "betterleaks", want: "betterleaks"},
		{name: "a copy from a sync", first: "nuclei", last: "nuclei", reports: "edge:zap", want: "edge:zap"},
		{name: "after a copy from a sync", first: "nuclei", last: "nuclei", reports: "zap", want: "edge:nmap,nuclei,zap",
			setup: `INSERT INTO finding_source_records (tenant_id, finding_id, channel, tool, first_seen_at, last_seen_at) VALUES ($1, $2, 'connector', 'edge:nmap', NOW(), NOW())`},
		{name: "a finding of a person", first: "manual", reports: "zap", want: "zap", setup: `UPDATE findings SET source = 'pentest' WHERE tenant_id = $1 AND id = $2`},
		{name: "closed as fixed since", first: "nuclei", last: "nuclei", reports: "zap", want: "zap",
			setup: `INSERT INTO finding_activities (tenant_id, finding_id, activity_type, actor_type, source, changes)
				VALUES ($1, $2, 'auto_resolved', 'scanner', 'auto', '{"new_status": "resolved", "closure_reason": "fixed"}')`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := f.finding(t, f.host, tc.first, "x", nil)
			if tc.last != "" {
				f.sighted(t, id, shared.ID{}, "scan", tc.last)
			}
			if tc.setup != "" {
				f.exec(t, tc.setup, f.tenant, id)
			}
			var fp string
			if err := f.db.QueryRowContext(context.Background(), `SELECT fingerprint FROM findings WHERE id = $1`, id.String()).Scan(&fp); err != nil {
				t.Fatal(err)
			}
			before := f.liveTools(t, id)
			src := vulnerability.SourceIdentity{Channel: "scan", Tool: tc.reports}
			for _, tenant := range []shared.ID{other, f.tenant, f.tenant} {
				if _, err := repo.UpsertSourceRecords(context.Background(), tenant, src, []vulnerability.SourceRecordValues{{Fingerprint: fp, Title: "T"}}); err != nil {
					t.Fatal(err)
				}
				if tenant == other && f.liveTools(t, id) != before {
					t.Fatal("another organization's report wrote a record")
				}
			}
			if got := f.liveTools(t, id); got != tc.want {
				t.Fatalf("live records %q, want %q", got, tc.want)
			}
		})
	}
}

// Host findings: each tool is judged by its own last report, whichever saw
// the finding first or last, and a host the run reported nothing on is looked
// at too.
func TestSeveralTools_HostScan(t *testing.T) {
	ctx := context.Background()
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	first, _ := f.run(t, f.scan, "completed", f.host)

	// zap found it first and saw it last; nuclei reported it in between.
	id := f.finding(t, f.host, "zap", "zap-report", nil)
	f.sees(t, id, "scan", "zap", "nuclei")
	f.sighted(t, id, first, "scan", "nuclei")

	cmd, report := f.run(t, f.scan, "completed", f.host)
	f.exec(t, `UPDATE commands SET payload = payload || '{"targets":["host.example.com"]}' WHERE tenant_id = $1`, f.tenant)
	f.receipt(t, cmd)
	q := ingestreport.CoverageQuery{CommandID: cmd, ToolName: "nuclei", ProfileID: f.profile.String(), AssetIDs: []shared.ID{f.host}, SeenScanIDs: []string{report},
		CoveredTargets: []string{"host.example.com"}}
	stale, _, err := repo.CoverageStaleFindings(ctx, f.tenant, q)
	if err != nil || !slices.Contains(stale, id) {
		t.Fatalf("stale %v, err %v: nuclei's own report was not used", stale, err)
	}
	q.ProfileID = f.otherProfile.String()
	if stale, _, err := repo.CoverageStaleFindings(ctx, f.tenant, q); err != nil || len(stale) != 0 {
		t.Fatalf("another profile: stale %v, err %v", stale, err)
	}
	assets, err := repo.CoverageCandidateAssets(ctx, f.tenant, "nuclei", []string{"host.example.com"})
	if err != nil || !slices.Contains(assets, f.host) {
		t.Fatalf("candidate assets %v, err %v", assets, err)
	}

	// The write checks again.
	if closed, err := repo.ResolveCoverageStale(ctx, f.tenant, []shared.ID{id}); err != nil || len(closed) != 0 {
		t.Fatalf("closed %v (err %v) while two tools see it", closed, err)
	}
	if !f.othersSee(t, f.tenant, "nuclei", true, id) {
		t.Fatal("zap still sees it")
	}
	if closed, err := repo.ResolveCoverageStale(ctx, f.tenant, []shared.ID{id}); err != nil || len(closed) != 1 {
		t.Fatalf("closed %v (err %v), want it closed with one tool left", closed, err)
	}
}

// Uploads: a file closes only what its tool alone sees, and judges a finding
// another tool saw last by the last sighting of the file's own tool.
func TestSeveralTools_Upload(t *testing.T) {
	ctx := context.Background()
	f := newCoverageFixture(t)
	repo := NewFindingRepository(&DB{DB: f.db})
	upload := shared.NewID()
	f.exec(t, `INSERT INTO ingest_receipts (id, tenant_id, source_kind, source_ref, tool_name) VALUES ($1, $2, 'upload', $3, 'nessus')`,
		upload, f.tenant, upload.String())

	byUpload := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, byUpload, "scan", "nuclei")
	f.sees(t, byUpload, "upload", "nessus")
	f.sighted(t, byUpload, shared.ID{}, "upload", "nessus")
	bySensor := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, bySensor, "scan", "nuclei", "nessus")
	f.sighted(t, bySensor, shared.ID{}, "scan", "nessus")

	assets := []shared.ID{f.host}
	stale, open, err := repo.ImportCoverageCandidates(ctx, f.tenant, assets, "nessus", upload)
	if err != nil || open != 2 || len(stale) != 1 || stale[0] != byUpload {
		t.Fatalf("stale %v open %d err %v, want only what an upload of nessus saw last (%s)", stale, open, err, byUpload)
	}
	cands, _, err := repo.FileCoverageCandidates(ctx, f.tenant, assets, "nessus", upload)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cands {
		if c.Closeable != (c.ID == byUpload) {
			t.Fatalf("candidate %s closeable %v", c.ID, c.Closeable)
		}
	}
	timed := []vulnerability.TimedClose{{ID: byUpload, At: time.Now().Add(time.Minute)}}
	if closed, err := repo.ResolveImportCoverage(ctx, f.tenant, assets, stale, "nessus", upload); err != nil || len(closed) != 0 {
		t.Fatalf("import closed %v (err %v) while nuclei sees it", closed, err)
	}
	if closed, err := repo.ResolveFileCoverage(ctx, f.tenant, assets, "nessus", upload, timed); err != nil || len(closed) != 0 {
		t.Fatalf("file closed %v (err %v) while nuclei sees it", closed, err)
	}
	f.othersSee(t, f.tenant, "nuclei", true, byUpload)
	if closed, err := repo.ResolveImportCoverage(ctx, f.tenant, assets, stale, "nessus", upload); err != nil || len(closed) != 1 {
		t.Fatalf("import closed %v (err %v), want it closed once nuclei stopped", closed, err)
	}
}

// Connector evidence reaches a finding another tool reported first, so its
// record cannot stay live for ever, and it closes only with no other tool.
func TestSeveralTools_ConnectorEvidence(t *testing.T) {
	ctx := context.Background()
	f := newCoverageFixture(t)
	va := NewVAEvidenceRepository(&DB{DB: f.db})
	id := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, id, "scan", "nuclei")
	f.sees(t, id, "connector", "tenable_sc")
	if err := va.RecordFindingKeys(ctx, f.tenant, "tenable_sc", []vaevidence.Key{{Fingerprint: "fp-" + id.String(),
		Identity: vaevidence.Identity{IP: "192.0.2.7"}, PluginID: "7001", PluginType: "remote"}}); err != nil {
		t.Fatal(err)
	}
	found, err := va.OpenFindingsForHosts(ctx, f.tenant, "tenable_sc", []string{"192.0.2.7"}, nil)
	if err != nil || !slices.Contains(found, id) {
		t.Fatalf("open findings %v, err %v", found, err)
	}
	facts, err := va.FindingFactsFor(ctx, f.tenant, "tenable_sc", found)
	if err != nil || len(facts) != 1 || !facts[0].HasKey || facts[0].Key.PluginID != "7001" {
		t.Fatalf("facts %+v, err %v", facts, err)
	}
	if closed, err := va.ResolveVerified(ctx, f.tenant, "tenable_sc", vaevidence.TriggerRescan, found); err != nil || len(closed) != 0 {
		t.Fatalf("closed %v (err %v) while nuclei sees it", closed, err)
	}
	if !f.othersSee(t, f.tenant, "tenable_sc", true, id) || f.liveTools(t, id) != "nuclei" {
		t.Fatalf("live records %q, want nuclei", f.liveTools(t, id))
	}
}

// A confirmed fix speaks for the tool whose check ran, and for no other.
func TestSeveralTools_Retest(t *testing.T) {
	ctx := context.Background()
	f := newCoverageFixture(t)
	repo := NewFindingRetestRepository(&DB{DB: f.db})
	settle := func(id shared.ID, outcome retest.Outcome) retest.SettleResult {
		t.Helper()
		rt := shared.NewID()
		f.exec(t, `INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at)
			VALUES ($1, $2, $3, 'manual', 'new', 'tpl', 'https://example.com', NOW() + interval '1 hour')`, rt, f.tenant, id)
		res, err := repo.Settle(ctx, retest.SettleInput{TenantID: f.tenant, RetestID: rt, FindingID: id, Outcome: outcome, TemplateID: "tpl",
			Source: vulnerability.ActivitySource("system"),
			Decide: func(vulnerability.FindingStatus) retest.SettleDecision {
				return retest.SettleDecision{Next: vulnerability.FindingStatusResolved, Change: outcome == retest.OutcomeConfirmedFixed}
			}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	two := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, two, "scan", "nuclei", "zap")
	if res := settle(two, retest.OutcomeStillVulnerable); len(res.StillSeenBy) != 0 || f.liveTools(t, two) != "nuclei,zap" {
		t.Fatalf("still vulnerable: %+v, live %q", res, f.liveTools(t, two))
	}
	res := settle(two, retest.OutcomeConfirmedFixed)
	if res.Moved || !slices.Equal(res.StillSeenBy, []string{"zap"}) || f.status(t, two) == "resolved" {
		t.Fatalf("closed while zap sees it: %+v, status %s", res, f.status(t, two))
	}
	if f.liveTools(t, two) != "zap" {
		t.Fatalf("live records %q, want zap", f.liveTools(t, two))
	}
	var named bool
	if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM finding_activities WHERE finding_id = $1
		AND activity_type = 'retest_completed' AND changes->'still_seen_by' ? 'zap')`, two.String()).Scan(&named); err != nil || !named {
		t.Fatalf("the timeline does not name zap (err %v)", err)
	}

	// With no other live record it closes as before, with a record or without.
	one := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, one, "scan", "nuclei")
	bare := f.finding(t, f.host, "nuclei", "x", nil)
	for _, id := range []shared.ID{one, bare} {
		if res := settle(id, retest.OutcomeConfirmedFixed); !res.Moved || f.status(t, id) != "resolved" || f.liveTools(t, id) != "" {
			t.Fatalf("not closed: %+v, status %s, live %q", res, f.status(t, id), f.liveTools(t, id))
		}
	}
}

// The timeline says once which tool stopped and which still see the finding.
func TestSeveralTools_TimelineSaysWhoStopped(t *testing.T) {
	f := newCoverageFixture(t)
	notes := func(id shared.ID) (out []string) {
		t.Helper()
		rows, err := f.db.QueryContext(context.Background(), `SELECT message FROM finding_activities
			WHERE tenant_id = $1 AND finding_id = $2 AND source = 'another_tool_sees' ORDER BY created_at`, f.tenant.String(), id.String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var m string
			if err := rows.Scan(&m); err != nil {
				t.Fatal(err)
			}
			out = append(out, m)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	id := f.finding(t, f.host, "nuclei", "x", nil)
	f.sees(t, id, "scan", "nuclei", "zap", "nikto")
	other := seedTestTenant(context.Background(), t, f.db)
	f.othersSee(t, f.tenant, "nuclei", false, id)
	f.othersSee(t, other, "nuclei", true, id)
	if got := notes(id); len(got) != 0 {
		t.Fatalf("a run that marks nothing wrote %q", got)
	}
	f.othersSee(t, f.tenant, "nuclei", true, id)
	f.othersSee(t, f.tenant, "nuclei", true, id)
	const want = "nuclei no longer reports it. Still reported by nikto, zap. The finding stays open"
	if got := notes(id); !slices.Equal(got, []string{want}) {
		t.Fatalf("timeline %q, want once %q", got, want)
	}
}
