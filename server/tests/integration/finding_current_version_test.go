package integration

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreceipt"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
)

// countedPackages counts the package versions an import asks the database for.
type countedPackages struct {
	software.PackageWriter
	lookups atomic.Int64
}

func (c *countedPackages) EnsurePackageVersion(ctx context.Context, tenantID shared.ID, purl software.PURL) (shared.ID, error) {
	c.lookups.Add(1)
	return c.PackageWriter.EnsurePackageVersion(ctx, tenantID, purl)
}

// A finding covers a product on an asset whatever its version. Its linked
// package follows what its first reporting tool reports, so an updated product
// is not shown with the version it had when it was first seen.
func TestFindingCurrentVersion_DB(t *testing.T) {
	g := newGoldenRig(t)
	packages := &countedPackages{PackageWriter: postgres.NewComponentRepository(&postgres.DB{DB: g.r.db})}
	g.svc.SetComponentRepository(packages)

	const cve = "CVE-2024-0001"
	seen := func(version string, at time.Time) ctis.Finding {
		f := ctis.Finding{AssetRef: "a", Type: ctis.FindingTypeVulnerability, Title: cve + " in product " + version,
			Severity: ctis.SeverityHigh, RuleID: cve,
			Vulnerability: &ctis.VulnerabilityDetails{IDs: []ctis.VulnerabilityID{{Type: "cve", ID: cve}}, PackageName: "product"}}
		if version != "" {
			f.Vulnerability.PURL, f.Vulnerability.InstalledVersion = "pkg:generic/vendor/product@"+version, version
		}
		if !at.IsZero() {
			f.LastSeenAt = &at
		}
		return f
	}
	report := func(t *testing.T, tn v2Tenant, tool string, findings ...ctis.Finding) {
		t.Helper()
		tid := tn.tenant
		// Only a file says when it saw its findings: a time makes it an upload.
		var upload *ingestreceipt.Source
		if findings[0].LastSeenAt != nil {
			upload = &ingestreceipt.Source{Kind: ingestreceipt.SourceUpload, Ref: shared.NewID().String()}
		}
		out, err := g.svc.Ingest(context.Background(),
			&sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive},
			ingest.Input{Options: ingest.Options{Receipt: upload}, Report: &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: tool},
				Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()},
				Assets:   []ctis.Asset{{ID: "a", Type: ctis.AssetTypeHost, Value: tn.tenant.String()[:8] + ".example.com"}},
				Findings: findings}})
		require.NoError(t, err)
		require.Empty(t, out.Errors)
	}
	// want checks that the tenant has one finding, with this package version and title.
	want := func(t *testing.T, tn v2Tenant, version, title string) {
		t.Helper()
		require.Len(t, g.rows(t, tn), 1, "one finding whatever the version")
		var gotVersion, gotTitle string
		require.NoError(t, g.r.db.QueryRowContext(context.Background(), `SELECT COALESCE(v.raw, ''), f.title FROM findings f
			LEFT JOIN software_versions v ON v.id = f.component_id WHERE f.tenant_id = $1`, tn.tenant.String()).Scan(&gotVersion, &gotTitle))
		require.Equal(t, version, gotVersion, "linked package version")
		require.Equal(t, title, gotTitle, "title")
	}
	const v1, v2 = cve + " in product 1.0", cve + " in product 1.1"
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("updated product", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, "collector", seen("1.0", time.Time{}))
		want(t, tn, "1.0", v1)
		report(t, tn, "collector", seen("1.1", time.Time{}))
		want(t, tn, "1.1", v2)
	})
	t.Run("older report arrives late", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, "collector", seen("1.1", now.Add(-time.Hour)))
		report(t, tn, "collector", seen("1.0", now.Add(-48*time.Hour)))
		want(t, tn, "1.1", v2)
		report(t, tn, "collector", seen("1.2", now.Add(-time.Minute)))
		want(t, tn, "1.2", cve+" in product 1.2")
	})
	t.Run("both versions in one report", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, "collector", seen("1.0", time.Time{}))
		for _, both := range [][]ctis.Finding{
			{seen("1.0", time.Time{}), seen("1.1", time.Time{})},
			{seen("1.1", time.Time{}), seen("1.0", time.Time{})},
		} {
			report(t, tn, "collector", both...)
			var got string
			require.NoError(t, g.r.db.QueryRowContext(context.Background(), `SELECT v.raw FROM findings f JOIN software_versions v ON v.id = f.component_id
				WHERE f.tenant_id = $1`, tn.tenant.String()).Scan(&got))
			require.Equal(t, "1.0", got, "the linked version is still installed")
		}
	})
	t.Run("one lookup for each version of a report", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, "collector", seen("1.0", time.Time{}))
		repeats := make([]ctis.Finding, 1001)
		for i := range repeats {
			repeats[i] = seen("1.0", time.Time{})
		}
		packages.lookups.Store(0)
		report(t, tn, "collector", repeats...)
		require.EqualValues(t, 1, packages.lookups.Load(), "1,000 repeats of one version cause no further lookup")
		packages.lookups.Store(0)
		report(t, tn, "collector", append(repeats, seen("1.1", time.Time{}), seen("1.1", time.Time{}))...)
		require.EqualValues(t, 2, packages.lookups.Load(), "a second version causes one")
		want(t, tn, "1.0", v1)
	})
	t.Run("another tool", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, "collector", seen("1.0", time.Time{}))
		report(t, tn, "other", seen("1.2", time.Time{}))
		want(t, tn, "1.0", v1)
	})
	t.Run("report without a version", func(t *testing.T) {
		tn := g.r.newTenant("collector")
		report(t, tn, "collector", seen("1.0", time.Time{}))
		noVersion := seen("1.1", time.Time{})
		noVersion.Title, noVersion.Vulnerability.PURL, noVersion.Vulnerability.InstalledVersion = v1, "pkg:generic/vendor/product", ""
		report(t, tn, "collector", noVersion)
		want(t, tn, "1.0", v1)
	})
	t.Run("another organization", func(t *testing.T) {
		a, b := g.r.newTenant("collector"), g.r.newTenant("collector")
		report(t, a, "collector", seen("1.0", time.Time{}))
		report(t, b, "collector", seen("1.0", time.Time{}))
		report(t, a, "collector", seen("1.1", time.Time{}))
		want(t, a, "1.1", v2)
		want(t, b, "1.0", v1)
	})
}
