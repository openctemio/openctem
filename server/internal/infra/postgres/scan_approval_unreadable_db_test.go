package postgres

import (
	"context"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/scangov"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A scan approval request whose stored detail this release cannot read used
// to fail the organization's whole list with a 500. It now reads as expired
// (no approval, no run on it), and the list works.
func TestScanApprovals_UnreadableRequestReadsExpired_DB(t *testing.T) {
	ctx := context.Background()
	db := openScanDB(t)
	tenant := seedScanTriggerTenant(ctx, t, db)
	repo := NewScanApprovalRepository(&DB{DB: db})

	scanID := shared.NewID()
	if _, err := db.ExecContext(ctx, `INSERT INTO scans (id, tenant_id, name, scan_type, scanner_name, targets)
		VALUES ($1, $2, $3, 'single', 'zap', ARRAY['app.example.com'])`,
		scanID.String(), tenant.String(), "unreadable "+scanID.String()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	def := scangov.Definition{Targets: []string{"app.example.com"}, ScanType: "single", ScannerName: "zap", Intensity: "intrusive"}
	ev := scangov.Evaluation{Mode: scangov.ModeOn, Required: true, Approvals: 1, Validity: scangov.ValidityRun}
	req := scangov.NewRequest(tenant, scanID, def, ev, "", "pentest", "", false, 14, now)
	if err := repo.Create(ctx, req); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE scan_approval_requests SET changes = '["free text"]' WHERE id = $1`, req.ID.String()); err != nil {
		t.Fatal(err)
	}

	list, n, err := repo.List(ctx, scangov.ListFilter{TenantID: tenant, Limit: 10})
	if err != nil || n != 1 || len(list) != 1 {
		t.Fatalf("list with an unreadable request: %v %d", err, n)
	}
	if list[0].Status != scangov.StatusExpired || len(list[0].Changes) != 0 {
		t.Fatalf("unreadable request: status %s", list[0].Status)
	}
	got, err := repo.Get(ctx, tenant, req.ID)
	if err != nil || got.Status != scangov.StatusExpired {
		t.Fatalf("get: %v", err)
	}
}
