package postgres

import (
	"context"
	"sort"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The shared provider filter reads its candidates in one bounded query:
// only address, CIDR and range entries, every status, never program
// entries, never another tenant's, and at most the limit. Requires
// DATABASE_URL.
func TestScopeTargetRepository_ListAddressPatterns(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := NewScopeTargetRepository(&DB{DB: db})
	tenant := seedTestTenant(ctx, t, db)
	other := seedTestTenant(ctx, t, db)
	entry := func(tid shared.ID, typ, pattern, status, extra string) {
		t.Helper()
		id := shared.NewID().String()
		if _, err := db.ExecContext(ctx, `INSERT INTO scope_targets (id, tenant_id, target_type, pattern, status, origin)
			VALUES ($1, $2, $3, $4, $5, 'manual')`, id, tid.String(), typ, pattern, status); err != nil {
			t.Fatal(err)
		}
		if extra != "" {
			if _, err := db.ExecContext(ctx, `UPDATE scope_targets SET `+extra+` WHERE id = $1`, id); err != nil {
				t.Fatal(err)
			}
		}
	}
	entry(tenant, "ip_address", "192.0.2.10", "active", "")
	entry(tenant, "cidr", "198.51.100.0/24", "inactive", "")
	entry(tenant, "ip_range", "203.0.113.1-203.0.113.9", "pending", "")
	entry(tenant, "domain", "*.addr.example.com", "active", "")
	// A program entry is another organization's scope.
	program := shared.NewID().String()
	if _, err := db.ExecContext(ctx, `INSERT INTO bounty_programs (id, tenant_id, name, terms_sha256, visibility)
		VALUES ($1, $2, 'addr-p', repeat('a', 64), 'public')`, program, tenant.String()); err != nil {
		t.Fatal(err)
	}
	entry(tenant, "ip_address", "192.0.2.99", "active", "authorization_source = 'program', program_id = '"+program+"'")
	entry(other, "ip_address", "192.0.2.11", "active", "")

	got, err := repo.ListAddressPatterns(ctx, tenant, 100)
	if err != nil {
		t.Fatal(err)
	}
	patterns := make([]string, 0, len(got))
	for _, p := range got {
		patterns = append(patterns, string(p.TargetType)+" "+p.Pattern)
	}
	sort.Strings(patterns)
	want := []string{"cidr 198.51.100.0/24", "ip_address 192.0.2.10", "ip_range 203.0.113.1-203.0.113.9"}
	if len(patterns) != len(want) {
		t.Fatalf("patterns = %v, want %v", patterns, want)
	}
	for i := range want {
		if patterns[i] != want[i] {
			t.Fatalf("patterns = %v, want %v", patterns, want)
		}
	}
	if capped, err := repo.ListAddressPatterns(ctx, tenant, 2); err != nil || len(capped) != 2 {
		t.Fatalf("limit 2: %d rows, err %v", len(capped), err)
	}
	if none, err := repo.ListAddressPatterns(ctx, tenant, 0); err != nil || len(none) != 0 {
		t.Fatalf("limit 0: %d rows, err %v", len(none), err)
	}
}
