package integration

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/vulnmatch"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	vm "github.com/openctemio/openctem/server/pkg/domain/vulnmatch"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type matchEnv struct {
	t       *testing.T
	pdb     *postgres.DB
	sw      *postgres.SoftwareRepository
	corpus  *postgres.CVECorpusRepository
	svc     *vulnmatch.Service
	vendor  string
	cveID   string
	product string
}

func newMatchEnv(t *testing.T) *matchEnv {
	t.Helper()
	db := setupTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	pdb := &postgres.DB{DB: db}
	e := &matchEnv{t: t, pdb: pdb, sw: postgres.NewSoftwareRepository(pdb), corpus: postgres.NewCVECorpusRepository(pdb),
		vendor: "vm" + uuid.NewString()[:8], product: "widget", cveID: testCVEID()}
	require.NoError(t, e.sw.EnsureCurated(context.Background(), software.CuratedProducts()))
	e.svc = vulnmatch.NewService(postgres.NewSoftwareMatchRepository(pdb),
		vulnmatch.TenantPolicy(postgres.NewTenantRepository(pdb)), postgres.NewFindingRepository(pdb), logger.NewNop())
	// The organization closes automatically (autoClosing, ingest_v2_binding_test.go):
	// these tests are about what the matcher closes, not about proposals.
	e.svc.SetClosureSettings(autoClosing{})
	e.feed(vm.Range{End: "2.0"})
	return e
}

// feed (re)publishes the test CVE with one range of the test product.
func (e *matchEnv) feed(r vm.Range) { e.feedVector(r, "") }

// feedVector is feed with the CVE's CVSS vector.
func (e *matchEnv) feedVector(r vm.Range, vector string) {
	e.t.Helper()
	score := 8.1
	c, err := vm.ParseCPE("cpe:2.3:a:" + e.vendor + ":" + e.product + ":*")
	require.NoError(e.t, err)
	_, err = e.corpus.ApplyPage(context.Background(), []cvecorpus.CVE{{
		ID: e.cveID, Status: "Analyzed", Description: "Widget overflow.", CVSSScore: &score, CVSSVector: vector, Severity: "high",
		Ranges: []cvecorpus.Range{{Product: c, Range: r}},
	}})
	require.NoError(e.t, err)
}

func (e *matchEnv) tenant(name string, enabled bool) shared.ID {
	e.t.Helper()
	id := createTestTenant(e.t, e.pdb.DB, name)
	// An organization that saved matching off has it off (one that never
	// saved it reads the default, on).
	section := `{"general": {"timezone": "UTC"}, "vuln_matching": {"enabled": false}}`
	if enabled {
		section = `{"general": {"timezone": "UTC"}, "vuln_matching": {"enabled": true}}`
	}
	_, err := e.pdb.Exec(`UPDATE tenants SET settings = $2::jsonb WHERE id = $1`, id.String(), section)
	require.NoError(e.t, err)
	return id
}

// observe links the product at version to a new asset of the tenant, the
// way ingest does (a CPE from a service probe: strong evidence), and tells
// the matcher.
func (e *matchEnv) observe(tenantID, assetID shared.ID, version string) shared.ID {
	e.t.Helper()
	return e.observeAt(tenantID, assetID, version, software.ClassProbe, software.ConfidenceCPE, time.Time{})
}

// observeAt is observe with the evidence class, confidence and observation
// time of the sighting (zero: now).
func (e *matchEnv) observeAt(tenantID, assetID shared.ID, version string, class software.EvidenceClass, confidence int, at time.Time) shared.ID {
	e.t.Helper()
	ctx := context.Background()
	if assetID.IsZero() {
		assetID = createTestAsset(e.t, e.pdb.DB, tenantID, "vm-asset-"+uuid.NewString()[:6])
	}
	p, ok := software.Parse(software.Observation{CPE: "cpe:2.3:a:" + e.vendor + ":" + e.product + ":" + version, Port: 443, Transport: "tcp", Location: "tcp/443", Source: software.SourceService})
	require.True(e.t, ok)
	refs, err := e.sw.Resolve(ctx, tenantID, []software.Identity{p.Identity})
	require.NoError(e.t, err)
	ref := refs[p.Identity]
	require.True(e.t, ref.Global, "the feed product must resolve globally")
	vid, err := e.sw.EnsureVersion(ctx, tenantID, ref, p.Version)
	require.NoError(e.t, err)
	_, err = e.sw.UpsertLinks(ctx, tenantID, []software.Link{{
		AssetID: assetID, ProductID: ref.ID, VersionID: vid, Location: "tcp/443", Port: 443, Transport: "tcp",
		Source: software.SourceService, Evidence: "widget/" + version, Confidence: confidence,
		Version: p.Version, Segments: p.Segments, Class: class, ObservedAt: at,
	}})
	require.NoError(e.t, err)
	e.svc.SoftwareChanged(tenantID, []shared.ID{assetID})
	return assetID
}

func (e *matchEnv) run() vulnmatch.Stats {
	e.t.Helper()
	st, err := e.svc.Run(context.Background(), time.Minute)
	require.NoError(e.t, err)
	return st
}

type matchRow struct {
	Status, Source, Method string
	Confidence             int
	Priority               string
}

func (e *matchEnv) findings(tenantID shared.ID) []matchRow {
	e.t.Helper()
	rows, err := e.pdb.Query(`SELECT status, source, COALESCE(closure_reason, '') || '/' || COALESCE(verification, ''), COALESCE(confidence, 0), COALESCE(priority_class, '')
		FROM findings WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2 ORDER BY created_at`, tenantID.String(), e.cveID)
	require.NoError(e.t, err)
	defer rows.Close()
	var out []matchRow
	for rows.Next() {
		var r matchRow
		require.NoError(e.t, rows.Scan(&r.Status, &r.Source, &r.Method, &r.Confidence, &r.Priority))
		out = append(out, r)
	}
	require.NoError(e.t, rows.Err())
	return out
}

func TestVulnMatching_EndToEnd(t *testing.T) {
	e := newMatchEnv(t)
	affected := e.tenant("vm-affected", true)
	patched := e.tenant("vm-patched", true)
	off := e.tenant("vm-off", false)

	assetA := e.observe(affected, shared.ID{}, "1.4.2")
	e.observe(patched, shared.ID{}, "2.1.0")
	e.observe(off, shared.ID{}, "1.4.2")
	e.run()

	// Only the organization running an affected version, with matching on,
	// gets a finding; nothing crosses to another organization.
	got := e.findings(affected)
	require.Len(t, got, 1)
	assert.Equal(t, "new", got[0].Status)
	assert.Equal(t, "va", got[0].Source)
	assert.Equal(t, 80, got[0].Confidence)
	assert.Empty(t, e.findings(patched))
	assert.Empty(t, e.findings(off), "matching is off for this organization")

	// A second pass changes nothing.
	e.run()
	assert.Len(t, e.findings(affected), 1)

	// Upgrade out of range: resolved, the version changed.
	e.observe(affected, assetA, "2.0.1")
	e.run()
	got = e.findings(affected)
	require.Len(t, got, 1)
	assert.Equal(t, "resolved", got[0].Status)
	assert.Equal(t, "fixed/source_reported", got[0].Method)

	// Downgrade back into range: the same finding reopens.
	e.observe(affected, assetA, "1.4.2")
	e.run()
	got = e.findings(affected)
	require.Len(t, got, 1)
	assert.Equal(t, "confirmed", got[0].Status)
}

func TestVulnMatching_AdvisoryUpdatedAndStale(t *testing.T) {
	e := newMatchEnv(t)
	advisory := e.tenant("vm-advisory", true)
	stale := e.tenant("vm-stale", true)
	e.observe(advisory, shared.ID{}, "1.4.2")
	staleAsset := e.observe(stale, shared.ID{}, "1.4.2")
	e.run()
	require.Len(t, e.findings(advisory), 1)
	require.Len(t, e.findings(stale), 1)

	// The software was not seen for 31 days: not observed (not fixed).
	_, err := e.pdb.Exec(`UPDATE asset_software SET last_seen_at = now() - interval '31 days' WHERE tenant_id = $1 AND asset_id = $2`,
		stale.String(), staleAsset.String())
	require.NoError(t, err)
	// The feed narrows the range so 1.4.2 is no longer affected.
	e.feed(vm.Range{End: "1.0"})
	require.NoError(t, postgres.NewSoftwareMatchRepository(e.pdb).QueueTenants(context.Background(), []shared.ID{stale}))
	e.run()

	got := e.findings(advisory)
	require.Len(t, got, 1)
	assert.Equal(t, "false_positive", got[0].Status)
	assert.Equal(t, "detection_error/source_reported", got[0].Method)
	got = e.findings(stale)
	require.Len(t, got, 1)
	// Not seen lately is stale, not fixed: the status stays open.
	assert.NotEqual(t, "resolved", got[0].Status)
	var observation string
	require.NoError(t, e.pdb.QueryRow(`SELECT observation_state FROM findings WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2`,
		stale.String(), e.cveID).Scan(&observation))
	assert.Equal(t, "stale", observation)
}

// A CVE a scanner already reported on the asset gets no second finding,
// and a scanner-reported finding is never closed by the matcher.
func TestVulnMatching_ScannerFindingWins(t *testing.T) {
	e := newMatchEnv(t)
	tn := e.tenant("vm-scanner", true)
	asset := createTestAsset(t, e.pdb.DB, tn, "vm-scanned")
	_, err := e.pdb.Exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, severity, message, status, fingerprint, cve_id)
		VALUES ($1, $2, $3, 'dast', 'nuclei', 'high', 'scanner', 'new', $4, $5)`,
		uuid.NewString(), tn.String(), asset.String(), "fp-"+uuid.NewString(), e.cveID)
	require.NoError(t, err)
	e.observe(tn, asset, "1.4.2")
	e.run()
	assert.Empty(t, e.findings(tn))

	var n int
	require.NoError(t, e.pdb.QueryRow(`SELECT count(*) FROM findings WHERE tenant_id = $1 AND cve_id = $2 AND status = 'new'`, tn.String(), e.cveID).Scan(&n))
	assert.Equal(t, 1, n)
}

// Every version is evaluated once, whatever the number of assets.
func TestVulnMatching_OneEvaluationPerVersion(t *testing.T) {
	e := newMatchEnv(t)
	for i := 0; i < 3; i++ {
		e.observe(e.tenant("vm-many", true), shared.ID{}, "1.4.2")
	}
	e.run()
	var rows int
	require.NoError(t, e.pdb.QueryRow(`
		SELECT count(*) FROM software_version_vulns m JOIN software_versions v ON v.id = m.software_version_id
		JOIN software_products p ON p.id = v.product_id WHERE p.cpe_vendor = $1`, e.vendor).Scan(&rows))
	assert.Equal(t, 1, rows)
}

// A CVE scored with a full CVSS 4.0 vector (base, threat, environmental and
// supplemental metrics: up to 178 characters, longer than the 100 the
// findings column used to hold) becomes a finding with its whole vector, and
// the platform's receipt books it as created, not failed.
func TestVulnMatching_CVSS4VectorIsStored(t *testing.T) {
	e := newMatchEnv(t)
	const vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U/CR:H/IR:H/AR:H" +
		"/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:H/MSI:S/MSA:S/S:P/AU:Y/R:U/V:C/RE:H/U:Amber"
	require.Greater(t, len(vector), 100)
	e.feedVector(vm.Range{End: "2.0"}, vector)
	e.svc.SetReceiptRecorder(postgres.NewIngestReceiptRepository(e.pdb))
	tn := e.tenant("vm-cvss4", true)
	other := e.tenant("vm-cvss4-other", true)
	e.observe(tn, shared.ID{}, "1.4.2")
	e.run()

	require.Len(t, e.findings(tn), 1, "the matched finding is stored")
	assert.Empty(t, e.findings(other), "nothing reaches an organization without the software")
	var stored string
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT cvss_vector FROM findings WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2`,
		tn.String(), e.cveID).Scan(&stored))
	assert.Equal(t, vector, stored, "the vector is kept whole")

	var created, failed int
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT findings_created, findings_failed FROM ingest_receipts
		WHERE tenant_id = $1 AND tool_name = 'version-match'`, tn.String()).Scan(&created, &failed))
	assert.Equal(t, 1, created)
	assert.Equal(t, 0, failed)
}

// A link its source observed gone (gone_at: the technology it came from
// left the asset's set after a full reading) is not current: the findings
// built on it lose their basis (observation stale, status kept, never
// "fixed"), and a CVE published afterwards creates no finding from it. A
// new sighting brings the link and its finding back.
func TestVulnMatching_GoneLinkMakesNoFindings(t *testing.T) {
	e := newMatchEnv(t)
	ctx := context.Background()
	org := e.tenant("vm-gone", true)
	asset := e.observe(org, shared.ID{}, "1.4.2")
	e.run()
	require.Len(t, e.findings(org), 1)

	_, err := e.pdb.ExecContext(ctx, `UPDATE asset_software SET gone_at = now() WHERE tenant_id = $1 AND asset_id = $2`,
		org.String(), asset.String())
	require.NoError(t, err)
	// A second CVE on the same version arrives after the software is gone.
	later := testCVEID()
	score := 9.8
	c, err := vm.ParseCPE("cpe:2.3:a:" + e.vendor + ":" + e.product + ":*")
	require.NoError(t, err)
	_, err = e.corpus.ApplyPage(ctx, []cvecorpus.CVE{{ID: later, Status: "Analyzed", Description: "Later.", CVSSScore: &score,
		Severity: "critical", Ranges: []cvecorpus.Range{{Product: c, Range: vm.Range{End: "2.0"}}}}})
	require.NoError(t, err)
	require.NoError(t, postgres.NewSoftwareMatchRepository(e.pdb).QueueTenants(ctx, []shared.ID{org}))
	e.run()

	var created int
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT count(*) FROM findings WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2`,
		org.String(), later).Scan(&created))
	assert.Zero(t, created, "a finding was created from software no longer observed")
	got := e.findings(org)
	require.Len(t, got, 1)
	assert.Equal(t, "new", got[0].Status, "basis gone is not fixed: the status stays")
	var observation string
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT observation_state FROM findings WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2`,
		org.String(), e.cveID).Scan(&observation))
	assert.Equal(t, "stale", observation)

	// Seen again: the link is current, the finding present, the later CVE matched.
	e.observe(org, asset, "1.4.2")
	e.run()
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT observation_state FROM findings WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2`,
		org.String(), e.cveID).Scan(&observation))
	assert.Equal(t, "present", observation)
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT count(*) FROM findings WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2`,
		org.String(), later).Scan(&created))
	assert.Equal(t, 1, created)
}

// A version change the CVE still covers keeps the finding open and moves
// its title to the version it is observed on now: the title never names a
// version the asset no longer runs.
func TestVulnMatching_VersionMoveRetitles(t *testing.T) {
	e := newMatchEnv(t)
	org := e.tenant("vm-retitle", true)
	asset := e.observe(org, shared.ID{}, "1.4.2")
	e.run()
	e.observe(org, asset, "1.5.0")
	e.run()
	var title, version, status string
	require.NoError(t, e.pdb.QueryRowContext(context.Background(), `SELECT title, metadata->'version_match'->>'version', status FROM findings
		WHERE tenant_id = $1 AND tool_name = 'version-match' AND cve_id = $2`, org.String(), e.cveID).Scan(&title, &version, &status))
	assert.Equal(t, "1.5.0", version)
	assert.Equal(t, e.cveID+" in "+e.product+" 1.5.0", title)
	assert.Equal(t, "new", status)
}
