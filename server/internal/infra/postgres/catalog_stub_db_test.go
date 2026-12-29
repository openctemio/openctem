package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cvecorpus"
	"github.com/openctemio/openctem/server/pkg/domain/softwarematch"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A tenant report naming a CVE creates at most an identity stub in the shared
// catalog: none of the report's text reaches what other tenants read, and the
// public corpus fills the row (docs/architecture/global-catalog-trust.md).

type cveCatalogRow struct {
	title, severity, origin string
	desc, vector            sql.NullString
	cvss                    sql.NullFloat64
	refs, affected          string
	fixed, aliases          string
	published               sql.NullTime
}

func readCatalogRow(ctx context.Context, t *testing.T, db *sql.DB, cve string) cveCatalogRow {
	t.Helper()
	var r cveCatalogRow
	if err := db.QueryRowContext(ctx, `
		SELECT title, severity, origin, description, cvss_vector, cvss_score, reference_urls::text,
			affected_versions::text, COALESCE(fixed_versions, '{}')::text, COALESCE(aliases, '{}')::text, published_at
		FROM vulnerabilities WHERE cve_id = $1 AND tenant_id IS NULL`, cve).
		Scan(&r.title, &r.severity, &r.origin, &r.desc, &r.vector, &r.cvss, &r.refs, &r.affected, &r.fixed, &r.aliases, &r.published); err != nil {
		t.Fatal(err)
	}
	return r
}

func craftedReport(t *testing.T, cve string) *vulnerability.Vulnerability {
	t.Helper()
	v := sensorReportedVuln(t, cve)
	v.UpdateDescription("tenant A internal host db01.corp.example.com is affected")
	v.AddReference(vulnerability.NewReference("scanner", "https://attacker.example.com/advisory"))
	v.SetFixedVersions([]string{"9.9.9-acme"})
	v.SetPublishedAt(time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC))
	return v
}

func cleanupCVE(t *testing.T, db *sql.DB, cves ...string) {
	t.Cleanup(func() {
		for _, c := range cves {
			for _, q := range []string{
				`DELETE FROM findings WHERE cve_id = $1`,
				`DELETE FROM vulnerabilities WHERE cve_id = $1`,
				`DELETE FROM cve_records WHERE cve_id = $1`,
				`DELETE FROM kev_catalog WHERE cve_id = $1`,
			} {
				_, _ = db.ExecContext(context.Background(), q, c)
			}
		}
	})
}

func assertStub(t *testing.T, r cveCatalogRow, cve string) {
	t.Helper()
	if r.origin != "report" || r.title != cve || r.desc.Valid || r.cvss.Valid || r.vector.Valid ||
		r.refs != "[]" || r.affected != "[]" || r.fixed != "{}" || r.aliases != "{}" || r.published.Valid || r.severity != "unknown" {
		t.Errorf("tenant report text reached the shared catalog row: %+v", r)
	}
}

func TestCatalogStub_TenantReportCreatesIdentityStubOnly(t *testing.T) {
	db := catalogTestDB(t)
	ctx := context.Background()
	cve := uniqueCVE()
	cleanupCVE(t, db, cve)

	if err := NewVulnerabilityRepository(&DB{DB: db}).UpsertBatchByCVE(ctx, []*vulnerability.Vulnerability{craftedReport(t, cve)}); err != nil {
		t.Fatal(err)
	}
	assertStub(t, readCatalogRow(ctx, t, db, cve), cve)
}

func TestCatalogStub_ReportOfACorpusCVETakesTheCorpusContent(t *testing.T) {
	db := catalogTestDB(t)
	ctx := context.Background()
	cve := uniqueCVE()
	cleanupCVE(t, db, cve)
	if _, err := db.ExecContext(ctx, `INSERT INTO cve_records (cve_id, description, cvss_score, cvss_vector, cvss_version, severity, published_at)
		VALUES ($1, 'feed description', 9.8, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', '3.1', 'critical', '2020-02-02')`, cve); err != nil {
		t.Fatal(err)
	}

	if err := NewVulnerabilityRepository(&DB{DB: db}).UpsertBatchByCVE(ctx, []*vulnerability.Vulnerability{craftedReport(t, cve)}); err != nil {
		t.Fatal(err)
	}
	r := readCatalogRow(ctx, t, db, cve)
	if r.origin != "nvd" || r.title != cve || r.desc.String != "feed description" || r.cvss.Float64 != 9.8 ||
		r.severity != "critical" || r.refs != "[]" || r.fixed != "{}" || r.published.Time.Year() != 2020 {
		t.Errorf("row not built from the corpus alone: %+v", r)
	}
}

func TestCatalogStub_CorpusImportFillsAStub(t *testing.T) {
	db := catalogTestDB(t)
	ctx := context.Background()
	cve, other := uniqueCVE(), uniqueCVE()
	cleanupCVE(t, db, cve, other)
	vulns := NewVulnerabilityRepository(&DB{DB: db})
	if err := vulns.UpsertBatchByCVE(ctx, []*vulnerability.Vulnerability{craftedReport(t, cve), craftedReport(t, other)}); err != nil {
		t.Fatal(err)
	}
	// The corpus already has a record for cve (so the page updates it) and
	// learns its content now; other is not in this page.
	if _, err := db.ExecContext(ctx, `INSERT INTO cve_records (cve_id) VALUES ($1)`, cve); err != nil {
		t.Fatal(err)
	}
	score := 7.5
	pub := time.Date(2021, 3, 3, 0, 0, 0, 0, time.UTC)
	if _, err := NewCVECorpusRepository(&DB{DB: db}).ApplyPage(ctx, []cvecorpus.CVE{{
		ID: cve, Description: "feed description", CVSSScore: &score, CVSSVersion: "3.1",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", Severity: "high", Published: &pub, TooManyRanges: true,
	}}); err != nil {
		t.Fatal(err)
	}
	r := readCatalogRow(ctx, t, db, cve)
	if r.origin != "nvd" || r.desc.String != "feed description" || r.cvss.Float64 != 7.5 || r.severity != "high" || !r.published.Valid {
		t.Errorf("corpus import did not fill the stub: %+v", r)
	}
	assertStub(t, readCatalogRow(ctx, t, db, other), other)
}

func TestCatalogStub_MatcherDefinitionFillsAStub(t *testing.T) {
	db := catalogTestDB(t)
	ctx := context.Background()
	cve := uniqueCVE()
	cleanupCVE(t, db, cve)
	if err := NewVulnerabilityRepository(&DB{DB: db}).UpsertBatchByCVE(ctx, []*vulnerability.Vulnerability{craftedReport(t, cve)}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO cve_records (cve_id, description, severity) VALUES ($1, 'feed description', 'medium')`, cve); err != nil {
		t.Fatal(err)
	}
	ids, err := NewSoftwareMatchRepository(&DB{DB: db}).EnsureDefinitions(ctx, []softwarematch.CVEInfo{{ID: cve}})
	if err != nil || ids[cve].IsZero() {
		t.Fatalf("EnsureDefinitions = %v %v", ids, err)
	}
	if r := readCatalogRow(ctx, t, db, cve); r.origin != "nvd" || r.desc.String != "feed description" || r.severity != "medium" {
		t.Errorf("the corpus never replaced the report stub: %+v", r)
	}
}

// The rows of a caller without an organization: none. Every row exists only
// because some organization has the CVE.
func TestCatalogView_NoOrganizationSeesNoRow(t *testing.T) {
	db := catalogTestDB(t)
	ctx := context.Background()
	fed := uniqueCVE()
	cleanupCVE(t, db, fed)
	if _, err := db.ExecContext(ctx, `INSERT INTO cve_records (cve_id, description) VALUES ($1, 'feed description')`, fed); err != nil {
		t.Fatal(err)
	}
	vulns := NewVulnerabilityRepository(&DB{DB: db})
	if err := vulns.UpsertBatchByCVE(ctx, []*vulnerability.Vulnerability{craftedReport(t, fed)}); err != nil {
		t.Fatal(err)
	}
	f := vulnerability.NewVulnerabilityFilter().WithCVEIDs(fed)
	f.CatalogView = true
	res, err := vulns.List(ctx, f, vulnerability.NewVulnerabilityListOptions(), pagination.New(1, 10))
	if err != nil || len(res.Data) != 0 || res.Total != 0 {
		t.Errorf("no organization sees %d rows (total %d), %v: want none", len(res.Data), res.Total, err)
	}
}
