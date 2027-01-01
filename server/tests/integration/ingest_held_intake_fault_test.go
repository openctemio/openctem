package integration

// A database fault while intake stores what it holds for review (or a
// report's package list) is not a verdict on those items: the ingest asks to
// be run again, so nothing is lost and nothing is held twice.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/software"
	"github.com/openctemio/openctem/server/pkg/logger"
)

var errRestarting = &pq.Error{Code: "57P01", Message: "terminating connection due to administrator command"}

// flakyResults fails Create while fails > 0.
type flakyResults struct {
	*postgres.SensorResultRepository
	fails atomic.Int32
}

func (f *flakyResults) Create(ctx context.Context, item *sensorresult.Item, limits sensorresult.Limits) error {
	if f.fails.Add(-1) >= 0 {
		return errRestarting
	}
	return f.SensorResultRepository.Create(ctx, item, limits)
}

// flakyPackages fails WritePackages while fails > 0.
type flakyPackages struct {
	*postgres.SoftwarePackageWriter
	fails atomic.Int32
}

func (f *flakyPackages) WritePackages(ctx context.Context, tenantID shared.ID, snap software.PackageSnapshot) (software.PackageWriteResult, error) {
	if f.fails.Add(-1) >= 0 {
		return software.PackageWriteResult{}, errRestarting
	}
	return f.SoftwarePackageWriter.WritePackages(ctx, tenantID, snap)
}

type heldFaultRig struct {
	*v2Rig
	svc *ingest.Service
	tn  v2Tenant
	agt *sensor.Sensor
}

func newHeldFaultRig(t *testing.T, tool string) *heldFaultRig {
	t.Helper()
	r := newV2Rig(t, ingest.DefaultBlindingGuard())
	tn := r.newTenant(tool)
	db := &postgres.DB{DB: r.db}
	svc := ingest.NewService(
		postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
		postgres.NewVulnerabilityRepository(db), postgres.NewComponentRepository(db),
		postgres.NewSensorRepository(db), postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
		postgres.NewAuditRepository(db), logger.NewNop())
	tid := tn.tenant
	return &heldFaultRig{v2Rig: r, svc: svc, tn: tn,
		agt: &sensor.Sensor{ID: tn.sensor, TenantID: &tid, Type: sensor.SensorTypeWorker, Status: sensor.SensorStatusActive}}
}

func (r *heldFaultRig) heldItems() (n, assets, findings int) {
	r.t.Helper()
	if err := r.db.QueryRowContext(context.Background(), `
		SELECT count(*), COALESCE(sum(assets_count), 0), COALESCE(sum(findings_count), 0)
		FROM sensor_result_quarantine WHERE tenant_id = $1`, r.tn.tenant.String()).Scan(&n, &assets, &findings); err != nil {
		r.t.Fatal(err)
	}
	return n, assets, findings
}

// runTwiceAfterFault runs the same delivery: the first attempt hits the
// fault and must ask to be run again with nothing held; the next ones hold
// the items exactly once.
func (r *heldFaultRig) runTwiceAfterFault(in ingest.Input) {
	r.t.Helper()
	ctx := context.Background()
	in.ReportID = shared.NewID().String()
	report := *in.Report
	run := func() (*ingest.Output, error) {
		rep := report
		rep.Assets = append([]ctis.Asset(nil), report.Assets...)
		rep.Findings = append([]ctis.Finding(nil), report.Findings...)
		again := in
		again.Report = &rep
		return r.svc.Ingest(ctx, r.agt, again)
	}
	if _, err := run(); !errors.Is(err, ingest.ErrRetryLater) {
		r.t.Fatalf("first attempt: want ErrRetryLater, got %v", err)
	}
	if n, _, _ := r.heldItems(); n != 0 {
		r.t.Fatalf("held items after the fault: %d", n)
	}
	for attempt := 2; attempt <= 3; attempt++ {
		out, err := run()
		if err != nil {
			r.t.Fatalf("attempt %d: %v", attempt, err)
		}
		if out.HoldLost {
			r.t.Fatalf("attempt %d: the held items are reported lost", attempt)
		}
		if n, assets, findings := r.heldItems(); n != 1 || assets != 1 || findings != 1 {
			r.t.Fatalf("attempt %d: %d held items (%d assets, %d findings), want 1/1/1", attempt, n, assets, findings)
		}
	}
}

func TestIngest_OutOfContractHoldSurvivesDatabaseFault(t *testing.T) {
	r := newHeldFaultRig(t, "dnsx")
	store := &flakyResults{SensorResultRepository: postgres.NewSensorResultRepository(&postgres.DB{DB: r.db})}
	store.fails.Store(1)
	r.svc.SetResultQuarantine(store, sensorresult.DefaultLimits())
	cmd := shared.NewID()
	r.runTwiceAfterFault(ingest.Input{
		Report: &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "dnsx"},
			Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()},
			Assets: []ctis.Asset{
				{ID: "d", Type: ctis.AssetTypeDomainName, Value: "hold.example.org"},
				{ID: "r", Type: ctis.AssetTypeRepository, Value: "github.com/other/extra"},
			},
			Findings: []ctis.Finding{{Type: ctis.FindingTypeVulnerability, Title: "on the repository",
				Severity: ctis.SeverityLow, RuleID: "held-1", AssetRef: "r"}},
		},
		Options: ingest.Options{Route: "ctis", Binding: ingest.Binding{
			Kind: ingest.BindingCommand, CommandID: &cmd, Tool: "dnsx", Targets: []string{"hold.example.org"}}},
	})
}

func TestIngest_LateHoldSurvivesDatabaseFault(t *testing.T) {
	r := newHeldFaultRig(t, "nuclei")
	store := &flakyResults{SensorResultRepository: postgres.NewSensorResultRepository(&postgres.DB{DB: r.db})}
	store.fails.Store(1)
	r.svc.SetResultQuarantine(store, sensorresult.DefaultLimits())
	cmd := shared.NewID()
	r.runTwiceAfterFault(ingest.Input{
		Report: &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "nuclei"},
			Metadata: ctis.ReportMetadata{ID: ctis.NewReportID(), GeneratedAt: time.Now().UTC()},
			Assets: []ctis.Asset{
				{ID: "in", Type: ctis.AssetTypeDomainName, Value: "late.example.org"},
				{ID: "out", Type: ctis.AssetTypeDomainName, Value: "elsewhere.example.net"},
			},
			Findings: []ctis.Finding{{Type: ctis.FindingTypeVulnerability, Title: "outside the run",
				Severity: ctis.SeverityLow, RuleID: "held-2", AssetRef: "out"}},
		},
		Options: ingest.Options{Route: "ctis", Binding: ingest.Binding{
			Kind: ingest.BindingLate, LateCommandID: &cmd, LateLeaseEpoch: 1, Tool: "nuclei",
			Targets: []string{"late.example.org"}}},
	})
}

func TestIngest_PackageListSurvivesDatabaseFault(t *testing.T) {
	r := newHeldFaultRig(t, "trivy")
	db := &postgres.DB{DB: r.db}
	writer := &flakyPackages{SoftwarePackageWriter: postgres.NewSoftwarePackageWriter(db)}
	writer.fails.Store(1)
	r.svc = ingest.NewService(
		postgres.NewAssetRepository(db), postgres.NewFindingRepository(db),
		postgres.NewVulnerabilityRepository(db), writer,
		postgres.NewSensorRepository(db), postgres.NewBranchRepository(db), postgres.NewTenantRepository(db),
		postgres.NewAuditRepository(db), logger.NewNop())
	r.agt.ID = shared.ID{} // a server-side ingest is trusted
	in := ingest.Input{ReportID: shared.NewID().String()}
	reportID := ctis.NewReportID()
	report := func() *ctis.Report {
		return &ctis.Report{Version: ctis.SchemaVersion, Tool: &ctis.Tool{Name: "trivy"},
			Metadata:     ctis.ReportMetadata{ID: reportID, GeneratedAt: time.Now().UTC()},
			Assets:       []ctis.Asset{{ID: "repo", Type: ctis.AssetTypeRepository, Value: r.tn.repo}},
			Dependencies: []ctis.Dependency{{ID: "e", Name: "express", Version: "4.18.0", PURL: "pkg:npm/express@4.18.0", AssetRef: "repo"}},
		}
	}
	linked := func() int {
		t.Helper()
		var n int
		if err := r.db.QueryRowContext(context.Background(),
			`SELECT count(*) FROM asset_software WHERE tenant_id = $1`, r.tn.tenant.String()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	in.Report = report()
	if _, err := r.svc.Ingest(context.Background(), r.agt, in); !errors.Is(err, ingest.ErrRetryLater) {
		t.Fatalf("first attempt: want ErrRetryLater, got %v", err)
	}
	for attempt := 2; attempt <= 3; attempt++ {
		in.Report = report()
		if _, err := r.svc.Ingest(context.Background(), r.agt, in); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		if n := linked(); n != 1 {
			t.Fatalf("attempt %d: %d packages linked, want 1", attempt, n)
		}
	}
}
