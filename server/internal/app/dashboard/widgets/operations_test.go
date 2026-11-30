package widgets

import (
	"context"
	"fmt"
	"testing"

	dashboardapp "github.com/openctemio/openctem/server/internal/app/dashboard"
	ccdom "github.com/openctemio/openctem/server/pkg/domain/compliancecheck"
	"github.com/openctemio/openctem/server/pkg/domain/dashboard"
	"github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// fakeFleet holds sensor state counts per organization.
type fakeFleet struct {
	byTenant map[shared.ID]map[string]int
	tenants  []shared.ID
}

func (f *fakeFleet) FleetStateCounts(_ context.Context, tenantID shared.ID) (map[string]int, error) {
	f.tenants = append(f.tenants, tenantID)
	return f.byTenant[tenantID], nil
}

// fakeBenchmarks returns a fixed list and records what it was asked for.
type fakeBenchmarks struct {
	list    []ccdom.BenchmarkPosture
	tenants []shared.ID
	scopes  []*shared.DataScope
	assets  []*shared.ID
	err     error
}

func (f *fakeBenchmarks) ListBenchmarks(_ context.Context, tenantID shared.ID, scope *shared.DataScope, assetID *shared.ID) ([]ccdom.BenchmarkPosture, error) {
	f.tenants = append(f.tenants, tenantID)
	f.scopes = append(f.scopes, scope)
	f.assets = append(f.assets, assetID)
	return f.list, f.err
}

func TestSensorStates_LadderOrderListsAndTenant(t *testing.T) {
	scope := restrictedScope()
	other := shared.NewID()
	fleet := &fakeFleet{byTenant: map[shared.ID]map[string]int{
		scope.TenantID: {"offline": 2, "online": 5, "degraded": 0, "never_connected": 1, "unknown_state": 4},
		other:          {"online": 99, "revoked": 7},
	}}
	s := NewService(nil, nil, &ctemFacts{}, nil)
	s.SetSensorFleet(fleet)
	v := s.widget(context.Background(), 0, surfaceWidget("sensors.state", "", ""), true, scope)
	if v.State != StateReady || v.Category == nil {
		t.Fatalf("state %s reason %s", v.State, v.Reason)
	}
	// Read for the reader's organization only.
	if len(fleet.tenants) != 1 || fleet.tenants[0] != scope.TenantID {
		t.Fatalf("read for %v", fleet.tenants)
	}
	rows := v.Category.Rows
	// Ladder order, empty states and unknown keys left out.
	if len(rows) != 3 || rows[0].Key != "online" || rows[1].Key != "offline" || rows[2].Key != "never_connected" {
		t.Fatalf("rows %+v", rows)
	}
	if v.Category.Total != 8 {
		t.Errorf("total %v", v.Category.Total)
	}
	if q := query(t, rows[1].Drill); q.Get("state") != "offline" || len(q) != 1 || rows[1].Drill[:9] != "/sensors?" {
		t.Errorf("offline list %s", rows[1].Drill)
	}
	if v.Drill != "/sensors" {
		t.Errorf("widget list %s", v.Drill)
	}

	// No sensor: not measured, never a healthy-looking empty fleet.
	fleet.byTenant[scope.TenantID] = nil
	v = s.widget(context.Background(), 0, surfaceWidget("sensors.state", "", ""), true, scope)
	if v.State != StateNotMeasured || v.Reason != ReasonNoSensors || v.Category != nil {
		t.Errorf("no sensors: %s %s %+v", v.State, v.Reason, v.Category)
	}

	// Unwired: not measured, no figure.
	s2 := NewService(nil, nil, &ctemFacts{}, nil)
	v = s2.widget(context.Background(), 0, surfaceWidget("sensors.state", "", ""), true, scope)
	if v.State != StateNotMeasured || v.Category != nil {
		t.Errorf("unwired: %+v", v)
	}

	// The fleet is counted as it is now: the spec refuses a time range.
	if _, err := dashboard.ParseWidgetSpec("metric", surfaceWidget("sensors.state", "30d", "").Config); err == nil {
		t.Error("a range on the sensor fleet breakdown was accepted")
	}
}

func TestSensorStates_PermissionAndModule(t *testing.T) {
	scope := restrictedScope()
	fleet := &fakeFleet{byTenant: map[shared.ID]map[string]int{scope.TenantID: {"online": 1}}}
	s := NewService(nil, nil, &ctemFacts{}, nil)
	s.SetSensorFleet(fleet)
	read := func() *DashboardData {
		return &DashboardData{Widgets: []WidgetValue{s.widget(context.Background(), 0, surfaceWidget("sensors.state", "", ""), true, scope)}}
	}
	// findings:read is not enough: the sensors page needs sensors:read.
	d := read()
	maskForbidden(d, dashboardapp.Caller{Has: func(p string) bool { return p == permission.FindingsRead.String() }})
	if w := d.Widgets[0]; w.State != StateUnsupported || w.Reason != ReasonForbidden || w.Category != nil {
		t.Errorf("not masked without sensors:read: %+v", w)
	}
	d = read()
	maskForbidden(d, dashboardapp.Caller{Has: func(p string) bool { return p == permission.SensorsRead.String() }})
	if d.Widgets[0].Category == nil {
		t.Error("masked with sensors:read")
	}

	// The sensors module off: not read, no figure, not offered.
	mods := &fakeModules{off: map[string]bool{scope.TenantID.String() + "/" + module.ModuleSensors: true}}
	s.SetModules(mods)
	fleet.tenants = nil
	v := s.widget(context.Background(), 0, surfaceWidget("sensors.state", "", ""), true, scope)
	if v.State != StateUnsupported || v.Reason != ReasonModuleOff || v.Category != nil || len(fleet.tenants) != 0 {
		t.Errorf("module off: %+v (reads %d)", v, len(fleet.tenants))
	}
	if s.MetricOffered(context.Background(), scope.TenantID, "sensors.state") {
		t.Error("catalog offers the fleet widget with the sensors module off")
	}
}

func benchmark(key string, pass, fail int) ccdom.BenchmarkPosture {
	return ccdom.BenchmarkPosture{Key: key, Name: "Bench " + key, Counts: ccdom.Counts{Pass: pass, Fail: fail}}
}

func TestComplianceBenchmarks_RatesInListOrderOverTheReadScope(t *testing.T) {
	scope := restrictedScope()
	list := []ccdom.BenchmarkPosture{
		benchmark("cis-linux", 30, 10),
		{Key: "manual-only", Name: "Manual", Counts: ccdom.Counts{Manual: 4, NotApplicable: 2}},
		benchmark("cis-docker", 9, 1),
	}
	list[2].Version = "1.6"
	b := &fakeBenchmarks{list: list}
	s := NewService(nil, nil, &ctemFacts{}, nil)
	s.SetComplianceBenchmarks(b)
	v := s.widget(context.Background(), 0, surfaceWidget("compliance.benchmarks", "", ""), true, scope)
	if v.State != StateReady || v.Category == nil {
		t.Fatalf("state %s reason %s", v.State, v.Reason)
	}
	// The list's statement, with the read's tenant and asset scope, all assets.
	if len(b.tenants) != 1 || b.tenants[0] != scope.TenantID || b.scopes[0] != scope.Assets || b.assets[0] != nil {
		t.Fatalf("read with %v %v %v", b.tenants, b.scopes, b.assets)
	}
	rows := v.Category.Rows
	// The list's order (failing first); a benchmark with nothing passed or
	// failed has no rate and is left out, never 0 %.
	if len(rows) != 2 || rows[0].Key != "cis-linux" || rows[1].Key != "cis-docker" {
		t.Fatalf("rows %+v", rows)
	}
	if rows[0].Value != 75 || *rows[0].N != 40 || rows[1].Value != 90 || rows[1].Label != "Bench cis-docker 1.6" {
		t.Errorf("rates %+v %+v", rows[0], rows[1])
	}
	// Total: passed over applicable of the rows shown (39 / 50).
	if v.Category.Total != 78 {
		t.Errorf("total %v", v.Category.Total)
	}
	if rows[0].Drill != complianceHref || v.Drill != complianceHref {
		t.Errorf("lists %s %s", rows[0].Drill, v.Drill)
	}

	// An organization read passes no asset scope (the whole organization).
	org := dashboard.ReadScope{TenantID: scope.TenantID}
	b.scopes = nil
	s.widget(context.Background(), 0, surfaceWidget("compliance.benchmarks", "", ""), true, org)
	if len(b.scopes) != 1 || b.scopes[0] != nil {
		t.Errorf("organization read scoped: %v", b.scopes)
	}
}

func TestComplianceBenchmarks_BoundsEmptyAndErrors(t *testing.T) {
	scope := restrictedScope()
	list := make([]ccdom.BenchmarkPosture, 0, 12)
	for i := range 12 {
		list = append(list, benchmark(fmt.Sprintf("b%02d", i), 1, 1))
	}
	b := &fakeBenchmarks{list: list}
	s := NewService(nil, nil, &ctemFacts{}, nil)
	s.SetComplianceBenchmarks(b)
	v := s.widget(context.Background(), 0, surfaceWidget("compliance.benchmarks", "", ""), true, scope)
	if v.Category == nil || len(v.Category.Rows) != maxBenchmarkRows {
		t.Fatalf("rows %+v", v.Category)
	}

	// Nothing checked in scope: not measured.
	b.list = []ccdom.BenchmarkPosture{{Key: "x", Counts: ccdom.Counts{NotApplicable: 3}}}
	v = s.widget(context.Background(), 0, surfaceWidget("compliance.benchmarks", "", ""), true, scope)
	if v.State != StateNotMeasured || v.Reason != ReasonNoBenchmarks || v.Category != nil {
		t.Errorf("no benchmarks: %+v", v)
	}

	// A read error is a failed widget, never an empty one.
	b.err = fmt.Errorf("boom")
	v = s.widget(context.Background(), 0, surfaceWidget("compliance.benchmarks", "", ""), true, scope)
	if v.State == StateReady || v.Category != nil {
		t.Errorf("error read as ready: %+v", v)
	}

	// Permission: the compliance view's own (findings:read).
	b.err = nil
	b.list = list[:1]
	d := &DashboardData{Widgets: []WidgetValue{s.widget(context.Background(), 0, surfaceWidget("compliance.benchmarks", "", ""), true, scope)}}
	maskForbidden(d, dashboardapp.Caller{Has: func(p string) bool { return p == permission.AssetsRead.String() }})
	if w := d.Widgets[0]; w.State != StateUnsupported || w.Reason != ReasonForbidden || w.Category != nil {
		t.Errorf("not masked without findings:read: %+v", w)
	}
}
