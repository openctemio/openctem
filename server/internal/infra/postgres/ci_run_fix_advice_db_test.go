package postgres

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The fix of a finding is read for the run's organization only, whatever ids
// the list holds.
func TestCIRunFindingFixAdvice_TenantScoped_DB(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewCIRunRepository(&DB{DB: db})
	tenantA, tenantB := seedTestTenant(ctx, t, db), seedTestTenant(ctx, t, db)
	seed := func(tenant shared.ID, fingerprint, remediation, metadata string) shared.ID {
		t.Helper()
		id, asset := shared.NewID(), seedTestAsset(ctx, t, db, tenant)
		if _, err := db.ExecContext(ctx, `
			INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, remediation, metadata)
			VALUES ($1, $2, $3, 'sast', 'semgrep', 'x', 'high', $4, 'new', $5::jsonb, $6::jsonb)`,
			id.String(), tenant.String(), asset.String(), fingerprint, remediation, metadata); err != nil {
			t.Fatalf("seed finding: %v", err)
		}
		return id
	}
	// The chain as the ingest stores it.
	chain, err := json.Marshal(map[string]any{vulnerability.FindingMetaDependency: vulnerability.NewDependencyInfo(false,
		[]string{"web-kit@2.1.0", "lodash@4.17.15"}).Meta()})
	if err != nil {
		t.Fatal(err)
	}
	code := seed(tenantA, "a1", `{"recommendation":"pass the value as a query parameter."}`, `{}`)
	lib := seed(tenantA, "a2", `null`, string(chain))
	other := seed(tenantB, "b1", `{"recommendation":"tenant B's words"}`, `{}`)

	got, err := repo.FindingFixAdvice(ctx, tenantA, []shared.ID{code, lib, other})
	if err != nil {
		t.Fatal(err)
	}
	if _, leaked := got[other]; leaked {
		t.Errorf("another organization's finding was read: %+v", got[other])
	}
	if got[code].Recommendation != "pass the value as a query parameter." || got[code].Through != "" {
		t.Errorf("code finding = %+v", got[code])
	}
	if got[lib].Through != "web-kit" {
		t.Errorf("library finding = %+v", got[lib])
	}
}
