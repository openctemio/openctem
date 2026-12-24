// Package scopereach answers which sensor reaches a private range in scope
// and applies a person's choice (docs/specs/private-range-sensor.md).
//
// Scope says what may be scanned, a scan zone which sensor reaches it. The
// two stay separate: a choice needs the right to manage zones, a zone
// authorizes no scan, and removing a scope entry changes no zone.
package scopereach

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/workrights"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// State says which sensor question an entry has.
type State string

const (
	// NotNeeded: not a private range, or a sensor already reaches it.
	NotNeeded State = "not_needed"
	// Missing: a private range no sensor reaches.
	Missing State = "missing"
	// OnApproval: a sensor is chosen and joins when the entry is approved.
	OnApproval State = "on_approval"
	// TooWide: a private range no scan zone can hold in one piece.
	TooWide State = "too_wide"
	// Applied: this request gave the range its sensor.
	Applied State = "applied"
	// Failed: the entry was saved, the sensor was not.
	Failed State = "failed"
)

// ErrForbidden: choosing a sensor needs sensors:zones:write.
var ErrForbidden = shared.NewDomainError("ZONES_FORBIDDEN", "choosing the sensor of a range needs the right to manage scan zones", shared.ErrForbidden)

// Choice is the sensor chosen for an entry that waits for approval.
type Choice struct {
	SensorID   shared.ID
	SensorName string
	ChosenBy   shared.ID
}

// View is an entry's state, with the waiting choice (OnApproval).
type View struct {
	State  State
	Choice *Choice
}

// Zones reads and changes the organization's scan zones (*scanzoneapp.Service).
type Zones interface {
	ListZones(ctx context.Context, tenantID string) ([]*scanzone.Zone, error)
	SensorName(ctx context.Context, tenantID, sensorID shared.ID) (string, error)
	Reach(ctx context.Context, tenantID, sensorID shared.ID, ranges []netip.Prefix, approvedBy string, actx auditapp.AuditContext) (*scanzone.Reach, error)
}

// Choices keeps the choices of waiting entries.
type Choices interface {
	Keep(ctx context.Context, tenantID shared.ID, targetIDs []shared.ID, sensorID, by shared.ID) error
	Take(ctx context.Context, tenantID, targetID shared.ID) (*Choice, error)
	Of(ctx context.Context, tenantID shared.ID, targetIDs []shared.ID) (map[string]Choice, error)
}

// Rights reads what a person may do now (*workrights.Checker).
type Rights interface {
	Check(ctx context.Context, w workrights.Work) (context.Context, workrights.Rights, error)
}

// Service answers and applies the choice.
type Service struct {
	zones   Zones
	choices Choices
	rights  Rights
	log     *logger.Logger
}

// NewService creates the service.
func NewService(zones Zones, choices Choices, rights Rights, log *logger.Logger) *Service {
	return &Service{zones: zones, choices: choices, rights: rights, log: log.With("service", "scope_reach")}
}

// privateRanges are the ranges of an entry that ask for a sensor.
func privateRanges(t scopedom.TargetType, pattern string) ([]netip.Prefix, error) {
	switch t {
	case scopedom.TargetTypeIPAddress, scopedom.TargetTypeIPRange, scopedom.TargetTypeCIDR:
		return scanzone.PrivateRanges(pattern)
	default:
		return nil, nil
	}
}

func state(zones []*scanzone.Zone, ranges []netip.Prefix, err error) State {
	switch {
	case err != nil:
		return TooWide
	case len(scanzone.WithoutSensor(zones, ranges)) > 0:
		return Missing
	default:
		return NotNeeded
	}
}

// Item is a value somebody is about to add.
type Item struct {
	Type    scopedom.TargetType
	Pattern string
}

// Ask answers the state of values that are not in scope yet.
func (s *Service) Ask(ctx context.Context, tenantID shared.ID, items []Item) ([]State, error) {
	zones, err := s.zones.ListZones(ctx, tenantID.String())
	if err != nil {
		return nil, err
	}
	out := make([]State, len(items))
	for i, it := range items {
		ranges, err := privateRanges(it.Type, it.Pattern)
		out[i] = state(zones, ranges, err)
	}
	return out, nil
}

// States answers the state of entries, by entry id. Only an entry in effect
// or waiting for approval asks; the zones are read once, and only when one
// of the entries is a private range.
func (s *Service) States(ctx context.Context, tenantID shared.ID, entries []*scopedom.Target) (map[string]View, error) {
	out := make(map[string]View, len(entries))
	var zones []*scanzone.Zone
	var waiting []shared.ID
	read := false
	for _, t := range entries {
		id := t.ID().String()
		out[id] = View{State: NotNeeded}
		if !t.IsActive() && !t.IsPending() {
			continue
		}
		ranges, rerr := privateRanges(t.TargetType(), t.Pattern())
		if rerr == nil && len(ranges) == 0 {
			continue
		}
		if !read {
			var err error
			if zones, err = s.zones.ListZones(ctx, tenantID.String()); err != nil {
				return nil, err
			}
			read = true
		}
		out[id] = View{State: state(zones, ranges, rerr)}
		if out[id].State == Missing && t.IsPending() {
			waiting = append(waiting, t.ID())
		}
	}
	if len(waiting) == 0 {
		return out, nil
	}
	chosen, err := s.choices.Of(ctx, tenantID, waiting)
	if err != nil {
		return nil, err
	}
	for id, c := range chosen {
		out[id] = View{State: OnApproval, Choice: &c}
	}
	return out, nil
}

// Allowed refuses a choice before anything is saved: the person must be
// allowed to manage zones, and the sensor must be the organization's own.
func (s *Service) Allowed(ctx context.Context, tenantID, sensorID shared.ID, mayManageZones bool) error {
	if !mayManageZones {
		return ErrForbidden
	}
	_, err := s.zones.SensorName(ctx, tenantID, sensorID)
	return err
}

// Choose gives the entries' private ranges a sensor: at once for entries in
// effect, at their approval for waiting ones. The caller checked Allowed.
// Each part that fails leaves its entries as they are, answered as Failed.
func (s *Service) Choose(ctx context.Context, tenantID, sensorID shared.ID, entries []*scopedom.Target, actx auditapp.AuditContext) (map[string]State, error) {
	views, err := s.States(ctx, tenantID, entries)
	if err != nil {
		return nil, err
	}
	out := make(map[string]State, len(entries))
	var now, later []shared.ID
	var ranges []netip.Prefix
	for _, t := range entries {
		id := t.ID().String()
		out[id] = views[id].State
		switch {
		case t.IsPending() && (out[id] == Missing || out[id] == OnApproval):
			later = append(later, t.ID())
		case out[id] == Missing:
			ps, _ := privateRanges(t.TargetType(), t.Pattern())
			ranges, now = append(ranges, ps...), append(now, t.ID())
		}
	}
	var failed error
	mark := func(ids []shared.ID, st State, err error) {
		if err != nil {
			st, failed = Failed, errors.Join(failed, err)
		}
		for _, id := range ids {
			out[id.String()] = st
		}
	}
	if len(now) > 0 {
		_, err := s.zones.Reach(ctx, tenantID, sensorID, ranges, "", actx)
		mark(now, Applied, err)
	}
	if len(later) > 0 {
		by, err := shared.IDFromString(actx.ActorID)
		if err == nil {
			err = s.choices.Keep(ctx, tenantID, later, sensorID, by)
		}
		mark(later, OnApproval, err)
	}
	return out, failed
}

// Approved applies the choice of an entry whose last approval just put it
// into effect. The right of the person who chose is read again: without it,
// or without the sensor, the entry stays in effect with nothing changed and
// its state says Missing.
func (s *Service) Approved(ctx context.Context, t *scopedom.Target, actx auditapp.AuditContext) error {
	c, err := s.choices.Take(ctx, t.TenantID(), t.ID())
	if err != nil || c == nil {
		return err
	}
	ranges, err := privateRanges(t.TargetType(), t.Pattern())
	if err != nil || len(ranges) == 0 {
		return nil //nolint:nilerr // a range no zone holds has nothing to apply
	}
	if _, _, err := s.rights.Check(ctx, workrights.Work{TenantID: t.TenantID(), PersonID: c.ChosenBy,
		Permissions: []permission.Permission{permission.ScanZonesWrite}}); err != nil {
		if r, ok := workrights.AsRefusal(err); ok {
			s.log.Info("the sensor chosen for a scope entry is not applied", "entry", t.ID().String(), "reason", string(r.Reason))
			return nil
		}
		return fmt.Errorf("check the right to manage scan zones: %w", err)
	}
	approver := actx.ActorID
	// The change is the choice of the person who made it.
	by := auditapp.AuditContext{TenantID: actx.TenantID, ActorID: c.ChosenBy.String(), RequestID: actx.RequestID}
	if _, err := s.zones.Reach(ctx, t.TenantID(), c.SensorID, ranges, approver, by); err != nil {
		if errors.Is(err, scanzone.ErrSensorNotFound) {
			return nil
		}
		return err
	}
	return nil
}

// Rejected drops the choice of a rejected entry.
func (s *Service) Rejected(ctx context.Context, t *scopedom.Target) error {
	_, err := s.choices.Take(ctx, t.TenantID(), t.ID())
	return err
}
