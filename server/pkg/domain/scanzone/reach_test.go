package scanzone

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func reachZone(t *testing.T, tenant shared.ID, name, rng string, age time.Duration, sensors ...shared.ID) *Zone {
	t.Helper()
	z, err := NewZone(tenant, name, "", false, []string{rng}, nil)
	if err != nil {
		t.Fatal(err)
	}
	z.SensorIDs, z.CreatedAt = sensors, z.CreatedAt.Add(-age)
	return z
}

func TestPrivateRanges(t *testing.T) {
	for pattern, want := range map[string]int{
		"10.1.0.0/16": 1, "10.1.0.5": 1, "10.1.0.1-10.1.0.2": 2, "fd00:1::/32": 1, "172.16.0.0/12": 1, " 192.168.0.0/16 ": 1,
		"192.0.2.0/24": 0, "example.com": 0, "*.example.com": 0, "https://10.1.0.5/": 0, "": 0,
		"127.0.0.1": 0, "169.254.169.254": 0,
		"10.255.255.255-11.0.0.1": 0, // partly public
	} {
		got, err := PrivateRanges(pattern)
		if err != nil || len(got) != want {
			t.Errorf("%q: %v %v, want %d", pattern, got, err, want)
		}
	}
	if _, err := PrivateRanges("fd00::/8"); !errors.Is(err, ErrRangeTooWide) {
		t.Errorf("fd00::/8: %v", err)
	}
}

// A revoked sensor stays assigned to its zones but reaches nothing.
func TestReach_RevokedSensorDoesNotCount(t *testing.T) {
	tenant, old, a := shared.NewID(), shared.NewID(), shared.NewID()
	ps, err := PrivateRanges("10.1.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	z := reachZone(t, tenant, "office", "10.0.0.0/8", 0, old)
	z.RevokedSensorIDs = []shared.ID{old}
	if got := WithoutSensor([]*Zone{z}, ps); len(got) != 1 {
		t.Fatalf("a zone with only a revoked sensor: without a sensor %v", got)
	}
	r, err := PlanReach([]*Zone{z}, ps, tenant, a, "this-server", nil)
	if err != nil || len(r.Assign) != 1 || r.Assign[0] != z || r.Create != nil || r.Extend != nil {
		t.Fatalf("%+v %v", r, err)
	}
	// Next to a sensor that works it changes nothing, and the zone is that
	// sensor's own.
	z.SensorIDs = []shared.ID{old, a}
	if got := WithoutSensor([]*Zone{z}, ps); len(got) != 0 {
		t.Fatalf("a zone with a working sensor: %v", got)
	}
	other, _ := PrivateRanges("192.168.0.0/16")
	if r, err = PlanReach([]*Zone{z}, other, tenant, a, "this-server", nil); err != nil || r.Extend == nil || r.Create != nil {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestPlanReach(t *testing.T) {
	tenant, a, b := shared.NewID(), shared.NewID(), shared.NewID()
	plan := func(t *testing.T, zones []*Zone, pattern string) *Reach {
		t.Helper()
		ps, err := PrivateRanges(pattern)
		if err != nil {
			t.Fatal(err)
		}
		r, err := PlanReach(zones, ps, tenant, a, "this-server", nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	t.Run("no zone: a new one named after the sensor", func(t *testing.T) {
		r := plan(t, nil, "10.1.0.0/16")
		if r.Create == nil || r.Create.Name != "this-server networks" || r.Create.RangeStrings()[0] != "10.1.0.0/16" || r.Extend != nil || r.Assign != nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("a name that is taken gets a number", func(t *testing.T) {
		r := plan(t, []*Zone{reachZone(t, tenant, "This-Server Networks", "10.9.0.0/16", 0, b)}, "10.1.0.0/16")
		if r.Create == nil || r.Create.Name != "this-server networks 2" {
			t.Fatalf("%+v", r.Create)
		}
	})
	t.Run("the oldest zone of only this sensor grows", func(t *testing.T) {
		old, young := reachZone(t, tenant, "old", "10.5.0.0/16", time.Hour, a), reachZone(t, tenant, "a-young", "10.6.0.0/16", 0, a)
		r := plan(t, []*Zone{young, old}, "10.1.0.0/16")
		if r.Extend == nil || r.Extend.ID != old.ID || !slices.Equal(r.Extend.RangeStrings(), []string{"10.1.0.0/16", "10.5.0.0/16"}) || r.Create != nil {
			t.Fatalf("%+v", r)
		}
		if len(old.Ranges) != 1 {
			t.Fatal("the plan changed the zone it read")
		}
	})
	t.Run("a zone shared with another sensor never grows", func(t *testing.T) {
		r := plan(t, []*Zone{reachZone(t, tenant, "site", "10.1.0.0/16", 0, a, b)}, "10.2.0.0/16")
		if r.Create == nil || r.Extend != nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("a zone without a sensor gets it", func(t *testing.T) {
		empty := reachZone(t, tenant, "empty", "10.0.0.0/8", 0)
		r := plan(t, []*Zone{empty}, "10.1.0.0/16")
		if len(r.Assign) != 1 || r.Assign[0] != empty || r.Create != nil || r.Extend != nil {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("the narrowest zone decides", func(t *testing.T) {
		wide, narrow := reachZone(t, tenant, "wide", "10.0.0.0/8", 0, b), reachZone(t, tenant, "narrow", "10.1.0.0/16", 0)
		r := plan(t, []*Zone{wide, narrow}, "10.1.0.0/16")
		if len(r.Assign) != 1 || r.Assign[0] != narrow {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("a range that has a sensor needs nothing", func(t *testing.T) {
		if r := plan(t, []*Zone{reachZone(t, tenant, "site", "10.0.0.0/8", 0, b)}, "10.1.0.0/16"); !r.Empty() {
			t.Fatalf("%+v", r)
		}
	})
	t.Run("a smaller site inside keeps its addresses", func(t *testing.T) {
		site := reachZone(t, tenant, "site", "10.1.0.0/16", 0, b)
		r := plan(t, []*Zone{site}, "10.0.0.0/8")
		if r.Create == nil {
			t.Fatalf("%+v", r)
		}
		r.Create.SensorIDs = []shared.ID{a}
		router := NewRouter([]*Zone{site, r.Create}, nil)
		for target, want := range map[string]shared.ID{"10.1.0.5": site.ID, "10.2.0.5": r.Create.ID} {
			if got := router.Route(context.Background(), target); got.Zone == nil || got.Zone.ID != want {
				t.Errorf("%s: %+v", target, got)
			}
		}
	})
	t.Run("too many zones", func(t *testing.T) {
		zones := make([]*Zone, MaxZonesPerTenant)
		for i := range zones {
			zones[i] = &Zone{ID: shared.NewID()}
		}
		ps, _ := PrivateRanges("10.1.0.0/16")
		if _, err := PlanReach(zones, ps, tenant, a, "s", nil); !errors.Is(err, ErrTooManyZones) {
			t.Fatal(err)
		}
	})
}
