package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// A row with NULL in a nullable column (written by an older release, a
// restore or another writer than the API) is listed with an empty value
// instead of failing the tenant's whole list with a 500. Another tenant's
// rows never appear.
func TestNullableColumnsListInsteadOf500(t *testing.T) {
	ctx := context.Background()
	db := openScanRecDB(t)
	tenant := seedScanRecTenant(ctx, t, db)
	other := seedScanRecTenant(ctx, t, db)

	for _, tid := range []string{tenant.String(), other.String()} {
		if _, err := db.ExecContext(ctx, `INSERT INTO scope_exclusions
			(tenant_id, exclusion_type, pattern, reason, status)
			VALUES ($1, 'domain', 'null-status.example.com', 'legacy row', NULL)`, tid); err != nil {
			t.Fatal(err)
		}
	}

	repo := NewScopeExclusionRepository(&DB{DB: db})
	tid := tenant.String()
	res, err := repo.List(ctx, scope.ExclusionFilter{TenantID: &tid}, pagination.New(1, 50))
	if err != nil {
		t.Fatalf("list with a NULL status: %v", err)
	}
	if len(res.Data) != 1 || res.Data[0].TenantID() != tenant || res.Data[0].Pattern() != "null-status.example.com" {
		t.Fatalf("want the tenant's one exclusion, got %d", len(res.Data))
	}
	if _, err := repo.ListActive(ctx, tenant); err != nil {
		t.Fatalf("list active with a NULL status: %v", err)
	}
}
