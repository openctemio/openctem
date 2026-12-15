package scan

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/scan"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// A zone whose jobs all wait for a sensor records an empty sensor list, not
// null: the run sheet reads it as a list.
func TestPlanZoneBatches_WaitingZoneRecordsAnEmptySensorList(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	zone := mustZone(t, tenant, "office", []string{"10.0.0.0/24"}, shared.NewID())
	svc := &Service{zones: &gateZones{zones: []*scanzone.Zone{zone}}, logger: logger.NewNop()}
	sc := &scan.Scan{TenantID: tenant, ScannerName: "nmap"}
	plan, err := svc.planZoneDispatch(ctx, sc, []*scanzone.Zone{zone}, []string{"10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	runContext := map[string]any{}
	if err := recordZonePlan(plan, runContext); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(runContext["zone_routing"])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"sensor_ids":[]`) || strings.Contains(string(raw), `"sensor_ids":null`) {
		t.Fatalf("zone routing %s, want an empty sensor list", raw)
	}
	if !strings.Contains(string(raw), `"queued_jobs":1`) {
		t.Fatalf("zone routing %s, want the job waiting", raw)
	}
}
