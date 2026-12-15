package postgres

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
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
	// Fail closed: an exclusion whose status was lost reads as active and
	// keeps protecting its target (an empty status would stop it).
	if got := res.Data[0].Status(); got != scope.StatusActive {
		t.Fatalf("a NULL status reads as %q, want active", got)
	}
	if _, err := db.ExecContext(ctx, `UPDATE scope_exclusions SET approved_at = NOW() WHERE tenant_id = $1`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	active, err := repo.ListActive(ctx, tenant)
	if err != nil || len(active) != 1 {
		t.Fatalf("an approved exclusion with a NULL status must stay in force: %d %v", len(active), err)
	}
}

// An API key whose rate limit was lost reads with the schema's default
// limit, never 0 (which the key authenticator treats as unlimited).
func TestNullRateLimitReadsAsDefault(t *testing.T) {
	ctx := context.Background()
	db := openScanRecDB(t)
	tenant := seedScanRecTenant(ctx, t, db)
	id := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO api_keys (id, tenant_id, name, key_hash, key_prefix, rate_limit)
		VALUES ($1, $2, 'null limit', $3, 'oc_null', NULL)`, id.String(), tenant.String(), "hash-"+id.String()); err != nil {
		t.Fatal(err)
	}
	k, err := NewAPIKeyRepository(&DB{DB: db}).GetByID(ctx, id, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if k.RateLimit() != 1000 {
		t.Fatalf("a NULL rate limit reads as %d, want the default 1000", k.RateLimit())
	}
}
