package postgres

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
)

// The CVE lookup (threat-intel enrichment) and the vulnerability catalog row
// the CVE page reads show the same facts for one CVE: KEV listed with the same
// dates, the same EPSS score. The lookup also carries the detail records, so
// the page can show the entry itself and not "not in KEV". Requires
// DATABASE_URL.
func TestEnrichCVE_AgreesWithTheCatalogRowOfTheSameCVE(t *testing.T) {
	sqlDB := openSensorDB(t)
	ctx := context.Background()
	repo := NewThreatIntelRepository(&DB{DB: sqlDB})
	cve := fmt.Sprintf("CVE-2097-%05d", rand.IntN(99999)) //nolint:gosec // a test id, not a secret
	t.Cleanup(func() {
		for _, q := range []string{
			`DELETE FROM kev_catalog WHERE cve_id = $1`,
			`DELETE FROM epss_scores WHERE cve_id = $1`,
			`DELETE FROM vulnerabilities WHERE cve_id = $1`,
		} {
			_, _ = sqlDB.ExecContext(context.Background(), q, cve)
		}
	})
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO vulnerabilities (cve_id, title, severity, cvss_score) VALUES ($1, 'x', 'critical', 9.5)`, cve); err != nil {
		t.Fatal(err)
	}
	added := time.Date(2026, 2, 19, 0, 0, 0, 0, time.UTC)
	due := time.Date(2026, 3, 12, 0, 0, 0, 0, time.UTC)
	if err := repo.KEV().Upsert(ctx, threatintel.NewKEVEntry(cve, "Example Vendor", "Example Product", "Remote code execution",
		"Allows a remote attacker to run code", added, due, "Unknown", "Apply the vendor update", []string{"CWE-78"})); err != nil {
		t.Fatalf("kev: %v", err)
	}
	if err := repo.EPSS().Upsert(ctx, threatintel.NewEPSSScore(cve, 0.484, 97.2, "v2025.03.14", time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))); err != nil {
		t.Fatalf("epss: %v", err)
	}
	if _, err := repo.PropagateToVulnerabilityCatalog(ctx); err != nil {
		t.Fatal(err)
	}

	var catalogKEV time.Time
	var catalogEPSS float64
	if err := sqlDB.QueryRowContext(ctx, `SELECT cisa_kev_date_added, epss_score FROM vulnerabilities WHERE cve_id = $1`, cve).Scan(&catalogKEV, &catalogEPSS); err != nil {
		t.Fatal(err)
	}

	got, err := repo.EnrichCVE(ctx, cve)
	if err != nil {
		t.Fatal(err)
	}
	if !got.InKEV || got.KEV == nil {
		t.Fatalf("the lookup says %s is not in KEV while the catalog lists it from %s", cve, catalogKEV)
	}
	if !got.KEV.DateAdded().Equal(catalogKEV) {
		t.Errorf("KEV added: lookup %s, catalog %s", got.KEV.DateAdded(), catalogKEV)
	}
	if got.KEV.VendorProject() != "Example Vendor" || got.KEV.Product() != "Example Product" {
		t.Errorf("KEV detail lost: %q %q", got.KEV.VendorProject(), got.KEV.Product())
	}
	if got.EPSS == nil || got.EPSS.Score() != catalogEPSS || got.EPSS.ModelVersion() != "v2025.03.14" {
		t.Fatalf("EPSS: lookup %+v, catalog %v", got.EPSS, catalogEPSS)
	}
}
