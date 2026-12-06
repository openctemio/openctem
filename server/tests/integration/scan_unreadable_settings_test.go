package integration

import (
	"context"
	"errors"
	"testing"

	scansvc "github.com/openctemio/openctem/server/internal/app/scan"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A scan whose stored step settings this release cannot read still opens,
// but a trigger refuses it instead of running it with guessed settings,
// and no command is dispatched.
func TestScanTrigger_RefusesUnreadableSettings(t *testing.T) {
	db := openLifecycleDB(t)
	ctx := context.Background()
	tenant := seedLifecycleTenant(ctx, t, db)
	seedScopeTarget(t, db, tenant, "domain", "unreadable.example.com")

	svc := newTriggerServiceWith(db)
	sc, err := svc.CreateScan(ctx, scansvc.CreateScanInput{TenantID: tenant.String(), Name: "unreadable",
		ScanType: "single", ScannerName: "nuclei", Targets: []string{"unreadable.example.com"}, TenantRunner: true})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE scans SET step_params = '{"*:vuln.templates": [1]}' WHERE id = $1`, sc.ID.String()); err != nil {
		t.Fatal(err)
	}

	before := countCommands(t, db, tenant)
	_, err = svc.TriggerScan(ctx, scansvc.TriggerScanExecInput{TenantID: tenant.String(), ScanID: sc.ID.String(), TriggerType: "manual"})
	if err == nil || !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("trigger of a scan with unreadable settings: %v", err)
	}
	if countCommands(t, db, tenant) != before {
		t.Fatal("a command was dispatched")
	}
}
