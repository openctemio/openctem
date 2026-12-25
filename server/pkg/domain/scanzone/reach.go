package scanzone

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Which sensor reaches a private range (docs/specs/private-range-sensor.md):
// the ranges that need an answer, and what the answer changes on the zones.

// ErrRangeTooWide: a zone cannot hold the range in one piece.
var ErrRangeTooWide = errors.New("the range is too wide for a scan zone")

// PrivateRanges returns the prefixes of an address, CIDR or address range
// when all of it is private address space, nil when it is anything else.
// ErrRangeTooWide: private, but no zone can hold it.
func PrivateRanges(pattern string) ([]netip.Prefix, error) {
	pattern = strings.TrimSpace(pattern)
	from, _, _ := strings.Cut(pattern, "-")
	from, _, _ = strings.Cut(from, "/")
	first, err := netip.ParseAddr(strings.TrimSpace(from))
	if err != nil || !IsPrivate(first) {
		return nil, nil //nolint:nilerr // a name, or a public address: no zone is asked for
	}
	ps, err := ParseRanges([]string{pattern})
	if err != nil {
		return nil, ErrRangeTooWide
	}
	for _, p := range ps {
		if !withinPrivate(p) {
			return nil, nil
		}
	}
	return ps, nil
}

func withinPrivate(p netip.Prefix) bool {
	return slices.ContainsFunc(privateRanges, func(q netip.Prefix) bool {
		return q.Bits() <= p.Bits() && q.Contains(p.Addr())
	})
}

// holders are the zones a target p is routed to: those with the narrowest
// range that contains all of it (more than one when they tie).
func holders(zones []*Zone, p netip.Prefix) []*Zone {
	best := 0
	for _, z := range zones {
		best = max(best, z.Covers(p))
	}
	var out []*Zone
	for _, z := range zones {
		if bits := z.Covers(p); bits >= 0 && bits == best {
			out = append(out, z)
		}
	}
	return out
}

// working are the zone's sensors that are not revoked.
func (z *Zone) working() []shared.ID {
	return slices.DeleteFunc(slices.Clone(z.SensorIDs), func(id shared.ID) bool { return slices.Contains(z.RevokedSensorIDs, id) })
}

func noSensor(zones []*Zone) bool {
	return !slices.ContainsFunc(zones, func(z *Zone) bool { return len(z.working()) > 0 })
}

// WithoutSensor returns the ranges no sensor reaches: in no zone, or only in
// zones that have no sensor but revoked ones.
func WithoutSensor(zones []*Zone, ranges []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ranges {
		if noSensor(holders(zones, p)) {
			out = append(out, p)
		}
	}
	return out
}

// Reach is what choosing a sensor changes. All empty: nothing to do.
type Reach struct {
	// Assign: zones that hold a range and have no working sensor; the sensor joins.
	Assign []*Zone
	// Extend: the sensor's own zone, already with the added ranges.
	Extend *Zone
	// Before are Extend's ranges before the change.
	Before []string
	// Create: a new zone for the sensor.
	Create *Zone
}

// Empty reports that every range already has a sensor.
func (r *Reach) Empty() bool { return len(r.Assign) == 0 && r.Extend == nil && r.Create == nil }

// PlanReach decides how the sensor gets the ranges that have none yet. A
// range never joins a zone that other sensors share, so no sensor gets a
// range nobody chose it for; a narrower zone inside a range keeps its
// addresses (the router takes the narrowest).
func PlanReach(zones []*Zone, ranges []netip.Prefix, tenantID, sensorID shared.ID, sensorName string, by *shared.ID) (*Reach, error) {
	out := &Reach{}
	var add []string
	for _, p := range WithoutSensor(zones, ranges) {
		hold := holders(zones, p)
		if len(hold) == 0 {
			add = append(add, p.String())
		}
		for _, z := range hold {
			if !slices.Contains(out.Assign, z) {
				out.Assign = append(out.Assign, z)
			}
		}
	}
	if len(add) == 0 {
		return out, nil
	}
	own := slices.DeleteFunc(slices.Clone(zones), func(z *Zone) bool {
		w := z.working()
		return len(w) != 1 || w[0] != sensorID
	})
	slices.SortFunc(own, func(a, b *Zone) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), strings.Compare(a.ID.String(), b.ID.String()))
	})
	for _, z := range own {
		next := *z
		wider := append(z.RangeStrings(), add...)
		if next.Update(nil, nil, nil, &wider) == nil { // else the zone is full
			out.Extend, out.Before = &next, z.RangeStrings()
			return out, nil
		}
	}
	if len(zones) >= MaxZonesPerTenant {
		return nil, ErrTooManyZones
	}
	z, err := NewZone(tenantID, SensorZoneName(sensorName, zones), "", false, add, by)
	if err != nil {
		return nil, err
	}
	out.Create = z
	return out, nil
}

// SensorZoneName is "<sensor> networks", numbered when the name is taken.
func SensorZoneName(sensor string, zones []*Zone) string {
	taken := make(map[string]bool, len(zones))
	for _, z := range zones {
		taken[strings.ToLower(z.Name)] = true
	}
	sensor = strings.TrimSpace(sensor)
	for len(sensor) > MaxNameLength-16 {
		r := []rune(sensor)
		sensor = string(r[:len(r)-1])
	}
	base := sensor + " networks"
	name := base
	for i := 2; taken[strings.ToLower(name)] && i <= MaxZonesPerTenant+1; i++ {
		name = fmt.Sprintf("%s %d", base, i)
	}
	return name
}
