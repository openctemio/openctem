package postgres

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A run's library findings carry the package, its installed version and the
// versions that fix them; a private package of another tenant is never read.
func TestRunFindingsPackage(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenant, other := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	asset := seedTestAsset(ctx, t, db, tenant)
	now := time.Now().UTC()

	software := func(owner any, name, version string) string {
		t.Helper()
		product, ver := shared.NewID().String(), shared.NewID().String()
		if _, err := db.ExecContext(ctx, `INSERT INTO software_products (id, tenant_id, part, purl_type, purl_namespace, purl_name, name, source)
			VALUES ($1, $2, 'a', 'pypi', '', $3, $3, 'observed')`, product, owner, name); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO software_versions (id, tenant_id, product_id, raw, normalized)
			VALUES ($1, $2, $3, $4, $4)`, ver, owner, product, version); err != nil {
			t.Fatal(err)
		}
		return ver
	}
	name := "lib-" + shared.NewID().String()[24:]
	mine := software(tenant.String(), name, "8.0.0")

	exp := now.Add(10 * time.Minute)
	_, hash, _ := cirun.NewToken()
	run := &cirun.Run{ID: shared.NewID(), TenantID: tenant, RepositoryAssetID: asset, Provider: cirun.ProviderGitHub,
		Issuer: cirun.GitHubIssuer, Repository: "github.com/acme/api", Ref: "refs/heads/main", Branch: "main",
		CommitSHA: "abcdef1234567", Status: cirun.StatusRunning, TokenHash: hash, TokenExpiresAt: &exp, CreatedAt: now, UpdatedAt: now}
	if err := repo.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	insert := func(fp string, component any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity,
				fingerprint, status, component_id, metadata) VALUES ($1, $2, $3, 'sca', 'trivy', 'm', 'high', $4, 'new', $5,
				'{"fixed_versions": ["8.3.2", "9.0.1"]}')`,
			shared.NewID().String(), tenant.String(), asset.String(), fp, component); err != nil {
			t.Fatal(err)
		}
	}
	insert("known", mine)
	insert("none", nil)
	if err := repo.RecordRunReport(ctx, tenant, run.ID, []string{"known", "none"}); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]cirun.RunFinding {
		t.Helper()
		fs, err := repo.RunFindings(ctx, tenant, run.ID, asset)
		if err != nil {
			t.Fatal(err)
		}
		byFP, err := repo.FindingsByFingerprints(ctx, tenant, asset, []string{"known", "none"})
		if err != nil || len(byFP) != len(fs) {
			t.Fatalf("by fingerprint: %d %v", len(byFP), err)
		}
		out := map[string]cirun.RunFinding{}
		for _, f := range fs {
			out[f.Fingerprint] = f
		}
		return out
	}
	got := read()
	if f := got["known"]; f.Package != name || f.PackageVersion != "8.0.0" || f.PackageType != "pypi" ||
		!slices.Equal(f.FixedVersions, []string{"8.3.2", "9.0.1"}) {
		t.Errorf("package: %+v", f)
	}
	if f := got["none"]; f.Package != "" || len(f.FixedVersions) != 2 {
		t.Errorf("no package: %+v", f)
	}

	// The catalog row now belongs to another tenant.
	for _, table := range []string{"software_versions", "software_products"} {
		if _, err := db.ExecContext(ctx, `UPDATE `+table+` SET tenant_id = $1 WHERE tenant_id = $2`, other.String(), tenant.String()); err != nil {
			t.Fatal(err)
		}
	}
	if f := read()["known"]; f.Package != "" || f.PackageVersion != "" {
		t.Errorf("another tenant's package was read: %+v", f)
	}
}
