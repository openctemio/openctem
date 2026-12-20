package postgres_test

import (
	"context"
	"database/sql"
	"testing"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The organization lookups pairing binds a codeless request with: never the
// system tenant, and "sole" only with exactly one organization.
func TestTenantRepository_PairingOrganizationLookups_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	sqldb, err := sql.Open("postgres", url)
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = sqldb.Close() }()
	if err := sqldb.PingContext(context.Background()); err != nil {
		t.Skipf("cannot reach DATABASE_URL: %v", err)
	}
	ctx := context.Background()
	repo := postgres.NewTenantRepository(&postgres.DB{DB: sqldb})
	id := shared.NewID()
	slug := "porg-" + id.String()
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, 'pairing org', $2)`, id.String(), slug); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = sqldb.ExecContext(ctx, `DELETE FROM tenants WHERE id = $1`, id.String()) })

	if got, ok, err := repo.OrganizationIDBySlug(ctx, slug); err != nil || !ok || got != id {
		t.Fatalf("by slug: %v %v %v", got, ok, err)
	}
	if _, ok, err := repo.OrganizationIDBySlug(ctx, "no-such-"+id.String()); err != nil || ok {
		t.Fatalf("unknown slug: %v %v", ok, err)
	}
	var systemSlug string
	if err := sqldb.QueryRowContext(ctx, `SELECT slug FROM tenants WHERE id = $1`, tenant.SystemTenantID).Scan(&systemSlug); err == nil {
		if _, ok, err := repo.OrganizationIDBySlug(ctx, systemSlug); err != nil || ok {
			t.Fatalf("the system tenant resolved: %v %v", ok, err)
		}
	}
	var n int
	_ = sqldb.QueryRowContext(ctx, `SELECT COUNT(*) FROM tenants WHERE id <> $1`, tenant.SystemTenantID).Scan(&n)
	got, ok, err := repo.SoleOrganizationID(ctx)
	if err != nil || ok != (n == 1) || (ok && got != id) {
		t.Fatalf("sole organization with %d organizations: %v %v %v", n, got, ok, err)
	}
}
