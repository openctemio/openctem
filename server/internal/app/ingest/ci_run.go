package ingest

import (
	"context"
	"strings"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/cirun"
	"github.com/openctemio/openctem/server/pkg/domain/ingestreport"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ProducerCIRun names the producer of a CI run's report in the ingest path
// (logs and the ingest audit): a CI run, never a sensor.
const ProducerCIRun = "ci-run"

// ciRunSubmitter is the submitter the ingest pipeline is handed for a CI
// run's report. A CI run is not a sensor and has no sensor row: the value
// carries only the tenant and a producer name, with a zero id and no sensor
// type, so findings carry no sensor id, no sensor's totals change, no
// sensor-role rule applies and no output contract is looked up. The ci_run
// binding decides what the report may change.
func ciRunSubmitter(tenantID, runID shared.ID) *sensor.Sensor {
	tid := tenantID
	return &sensor.Sensor{
		TenantID: &tid,
		Name:     ProducerCIRun + " " + runID.String(),
		Status:   sensor.SensorStatusActive,
	}
}

// IngestForCIRun applies a report a CI run uploaded with its run token
// (docs/rfcs/RFC-051-ci-runner-identity-and-gate.md). The binding limits the
// report to the run's repository; the caller has already checked that every
// asset in the report is that repository.
// addPackagesOnly: the repository's package list gains the report's packages
// and loses none.
//
// A run older than one that reported already (the pipeline number decides)
// adds findings and packages only: it reopens nothing that a newer run no
// longer has, and does not become the branch's last commit.
func (s *Service) IngestForCIRun(ctx context.Context, tenantID, runID shared.ID, repository string, report *ctis.Report, addPackagesOnly bool) (*Output, error) {
	place, err := s.ciRunPlace(ctx, tenantID, runID, report)
	if err != nil {
		return nil, err
	}
	binding := CIRunBinding(runID, repository)
	binding.DispatchedAt = place.StartedAt
	return s.Ingest(withCIRun(ctx, ciRunRef{id: runID, older: place.Older}), ciRunSubmitter(tenantID, runID), Input{
		Report: report,
		Options: Options{
			Binding:                 binding,
			Route:                   "ci",
			RequireAssetForFindings: true,
			NoCatalogWrites:         true,
			DeferSensorStats:        true,
			AddPackagesOnly:         addPackagesOnly || place.OlderForTool,
		},
	})
}

// nameRunRepository gives the repository of a CI run the name it is stored
// under. A CTIS value has no port, the name of a repository on a server with
// its own port does: without it the report would land on a second asset.
func nameRunRepository(report *ctis.Report, b Binding) {
	if b.Kind != BindingCIRun || len(b.Targets) != 1 {
		return
	}
	name := b.Targets[0]
	for i := range report.Assets {
		if a := &report.Assets[i]; a.Type == ctis.AssetTypeRepository && strings.EqualFold(a.Value, cirun.NameWithoutPort(name)) {
			a.Value = name
		}
	}
}

// ciRunOrderRepo knows the order of CI runs (the postgres finding repository).
type ciRunOrderRepo interface {
	CIRunPlace(ctx context.Context, tenantID, runID shared.ID, tool string) (ingestreport.CIRunPlace, error)
	AutoReopenForCIRun(ctx context.Context, tenantID, runID shared.ID, fingerprints []string, observedAt time.Time) (map[string]vulnerability.ReopenedFinding, error)
	NoteSeenInOlderCommit(ctx context.Context, tenantID, runID shared.ID, fingerprints []string) error
}

func (s *Service) ciRunPlace(ctx context.Context, tenantID, runID shared.ID, report *ctis.Report) (ingestreport.CIRunPlace, error) {
	repo, ok := s.findingRepo.(ciRunOrderRepo)
	if !ok {
		return ingestreport.CIRunPlace{}, nil
	}
	tool := ""
	if report != nil && report.Tool != nil {
		tool = report.Tool.Name
	}
	return repo.CIRunPlace(ctx, tenantID, runID, tool)
}

// ciRunRef is the CI run an ingest belongs to.
type ciRunRef struct {
	id shared.ID
	// older: a newer pipeline of the branch reported already.
	older bool
}

type ciRunKey struct{}

func withCIRun(ctx context.Context, r ciRunRef) context.Context {
	return context.WithValue(ctx, ciRunKey{}, r)
}

func ciRunOf(ctx context.Context) (ciRunRef, bool) {
	r, ok := ctx.Value(ciRunKey{}).(ciRunRef)
	return r, ok
}
