package postgres

import "testing"

// Naming component_id in the shared re-sighting UPDATE would run its tenant
// check, a lookup, for every finding of every report. A moved link has its own
// statement (movePackageLinks).
func TestEnrichColumns_LeaveThePackageLinkOut(t *testing.T) {
	for _, c := range enrichColumnDefs {
		if c.name == "component_id" {
			t.Fatal("component_id is in enrichColumnDefs; write it with movePackageLinks")
		}
	}
}
