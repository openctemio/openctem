package widgets

// The sensor fleet and compliance benchmark breakdowns
// (docs/architecture/dashboards.md, "Sensor fleet and compliance
// benchmarks"). Each is read through the same code as the page it opens, so
// a row equals its list for the same reader, and is stored in the snapshot
// like every widget.

import (
	"context"
	"net/url"

	ccdom "github.com/openctemio/openctem/server/pkg/domain/compliancecheck"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Metric ids of this file.
const (
	metricSensorState          = "sensors.state"
	metricComplianceBenchmarks = "compliance.benchmarks"
)

// Reasons of the operations breakdowns.
const (
	// ReasonNoSensors: the organization has no sensor, so "none offline"
	// would read as a healthy fleet.
	ReasonNoSensors = "no_sensors"
	// ReasonNoBenchmarks: no compliance benchmark was checked on an asset
	// in the scope.
	ReasonNoBenchmarks = "no_benchmarks"
)

const (
	sensorsHref = "/sensors"
	// complianceHref is the compliance view of the findings list: one row
	// per benchmark with the same pass rate, over the same assets.
	complianceHref = "/findings?practice=compliance"
	// maxBenchmarkRows bounds the benchmark rows of a widget.
	maxBenchmarkRows = 8
)

// SensorFleetReader counts the organization's sensors by operational state,
// computed as the sensors page computes it (the handler's fleet summary).
type SensorFleetReader interface {
	FleetStateCounts(ctx context.Context, tenantID shared.ID) (map[string]int, error)
}

// ComplianceBenchmarkReader reads the benchmark posture over a scope
// (*postgres.ComplianceCheckRepository, the statement of the list).
type ComplianceBenchmarkReader interface {
	ListBenchmarks(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, assetID *shared.ID) ([]ccdom.BenchmarkPosture, error)
}

// SetSensorFleet wires the fleet reader; unwired, the widget is not measured.
func (s *Service) SetSensorFleet(r SensorFleetReader) { s.fleet = r }

// SetComplianceBenchmarks wires the benchmark reader; unwired, the widget is
// not measured.
func (s *Service) SetComplianceBenchmarks(r ComplianceBenchmarkReader) { s.benchmarks = r }

// sensorStates counts the organization's sensors by state, in ladder order.
// Sensors are an organization resource, not assets: every reader with
// sensors:read sees the whole fleet on the sensors page, so the figure is
// the same for a personal and an organization read. A row opens the sensors
// list filtered to that state; a state with no sensor is left out.
func (s *Service) sensorStates(ctx context.Context, v *WidgetValue, scope dashboard.ReadScope) error {
	if s.fleet == nil {
		v.State, v.Reason = StateNotMeasured, ReasonFailed
		return nil
	}
	counts, err := s.fleet.FleetStateCounts(ctx, scope.TenantID)
	if err != nil {
		return err
	}
	out := &CategoryValue{Rows: make([]CategoryRow, 0, len(counts))}
	for _, st := range sensor.AllStates() {
		n := counts[string(st)]
		if n <= 0 {
			continue
		}
		out.Rows = append(out.Rows, CategoryRow{Key: string(st), Value: float64(n), Drill: sensorsStateHref(string(st))})
		out.Total += float64(n)
	}
	if out.Total == 0 {
		v.State, v.Reason = StateNotMeasured, ReasonNoSensors
		return nil
	}
	v.Category = out
	v.Drill = sensorsHref
	return nil
}

// sensorsStateHref is the sensors list filtered to one state (the page's own
// `state` parameter).
func sensorsStateHref(state string) string {
	q := url.Values{}
	q.Set("state", state)
	return sensorsHref + "?" + q.Encode()
}

// complianceBenchmarks is the pass rate of each benchmark over the reader's
// assets, read with the compliance view's own statement and scope, failing
// first (the list's order), at most maxBenchmarkRows. A benchmark with no
// passed or failed control (only not applicable, manual or errors) has no
// rate and is left out, never shown as 0 %. Total is the pass rate over the
// benchmarks shown.
func (s *Service) complianceBenchmarks(ctx context.Context, v *WidgetValue, scope dashboard.ReadScope) error {
	if s.benchmarks == nil {
		v.State, v.Reason = StateNotMeasured, ReasonFailed
		return nil
	}
	list, err := s.benchmarks.ListBenchmarks(ctx, scope.TenantID, scope.Assets, nil)
	if err != nil {
		return err
	}
	out := &CategoryValue{Rows: make([]CategoryRow, 0, min(len(list), maxBenchmarkRows))}
	var pass, applicable int64
	for _, b := range list {
		if len(out.Rows) == maxBenchmarkRows {
			break
		}
		app := int64(b.Counts.Applicable())
		if app == 0 {
			continue
		}
		label := b.Name
		if b.Version != "" {
			label += " " + b.Version
		}
		n := app
		out.Rows = append(out.Rows, CategoryRow{
			Key: b.Key, Label: label, Value: share(int64(b.Counts.Pass), app), N: &n, Drill: complianceHref,
		})
		pass += int64(b.Counts.Pass)
		applicable += app
	}
	if len(out.Rows) == 0 {
		v.State, v.Reason = StateNotMeasured, ReasonNoBenchmarks
		return nil
	}
	out.Total = share(pass, applicable)
	v.Category = out
	v.Drill = complianceHref
	return nil
}
