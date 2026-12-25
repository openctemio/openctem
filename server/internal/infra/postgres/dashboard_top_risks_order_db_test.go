package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The executive summary's top risks follow the ranking of "Fix next": the
// priority class, then the severity. The EPSS score only orders findings that
// are equal in both, so Low and Informational findings never come before a
// Critical one of the same class.
func TestExecutiveSummary_TopRisksBySeverityInTheClass_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	tenant := seedTestTenant(ctx, t, db)
	asset := seedOwnedAsset(ctx, t, db, tenant, nil)
	add := func(title, severity, class string, epss float64) {
		id := shared.NewID().String()
		if _, err := db.ExecContext(ctx, `
			INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, title, message, severity, fingerprint, status, priority_class, epss_score)
			VALUES ($1, $2, $3, 'sca', 'test', $4, 'msg', $5, $8, 'new', NULLIF($6, ''), $7)`,
			id, tenant.String(), asset.String(), title, severity, class, epss, id); err != nil {
			t.Fatal(err)
		}
	}
	add("info P0", "info", "P0", 0.99)
	add("low P0", "low", "P0", 0.98)
	add("no class", "critical", "", 0.97)
	add("critical P1", "critical", "P1", 0.96)
	add("critical P0", "critical", "P0", 0.01)
	add("high P0, less likely", "high", "P0", 0.10)
	add("high P0, more likely", "high", "P0", 0.20)

	s, err := NewDashboardRepository(db).GetExecutiveSummary(ctx, tenant, nil, nil, 30)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(s.TopRisks))
	for _, r := range s.TopRisks {
		got = append(got, r.FindingTitle)
	}
	want := "critical P0; high P0, more likely; high P0, less likely; low P0; info P0"
	if strings.Join(got, "; ") != want {
		t.Errorf("top risks = %s\nwant %s", strings.Join(got, "; "), want)
	}
}
