package postgres

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The shared system-row predicates name the system tenant as a literal so
// the tenantsql check can fold them; it must be tenant.SystemTenantID.
func TestSystemRowPredicatesUseSystemTenant(t *testing.T) {
	if want := "'" + tenant.SystemTenantID + "'::uuid"; sqlSystemTenantID != want {
		t.Fatalf("sqlSystemTenantID = %s, want %s", sqlSystemTenantID, want)
	}
	for _, p := range []string{sqlSystemScanProfile, sqlSystemScanWorkflow} {
		if p != "(is_system AND tenant_id = "+sqlSystemTenantID+")" &&
			p != "(is_system_template AND tenant_id = "+sqlSystemTenantID+")" {
			t.Errorf("unexpected system-row predicate %q", p)
		}
	}
}
