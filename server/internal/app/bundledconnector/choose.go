package bundledconnector

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// States of the bundled connector, as a platform administrator sees them.
const (
	StateNotInstalled          = "not_installed"
	StateNotChosen             = "not_chosen"
	StatePreviouslyUsed        = "previously_used"
	StateWaiting               = "waiting_connector"
	StateRunning               = "running"
	StateLostConnection        = "lost_connection"
	StateOrganizationSuspended = "organization_suspended"
	StateOrganizationDeleted   = "organization_deleted"
)

// ActionChosen is the platform audit action of a change of the named
// organization.
const ActionChosen = "platform.tenable_connector_changed"

// Retirer revokes the connector a previous organization had and cancels its
// open connector jobs.
type Retirer interface {
	RetireConnector(ctx context.Context, tenantID, sensorID, by shared.ID) error
}

// SetRetirer wires what Choose does with the previous connector.
func (s *Service) SetRetirer(r Retirer) { s.retirer = r }

// Organization is one organization as the setting shows it. Name and Status
// are empty for a deleted one.
type Organization struct {
	ID     shared.ID
	Name   string
	Status string
}

// Chosen is the setting as a platform administrator reads it.
type Chosen struct {
	Organization *Organization // the named one
	Previous     *Organization // used it before, serves nobody now
	State        string
	Version      int
	ChangedAt    time.Time
	ChangedBy    *shared.ID
}

// Change is what Choose did.
type Change struct {
	// Previous lost the connector: it was named, or its connector was still
	// recorded.
	Previous *shared.ID
	Next     *shared.ID
	Sensor   *shared.ID // its connector, to be retired
	// RetireError is why the previous connector was not revoked; it gets no
	// keys either way.
	RetireError error
}

// Chosen reads who the connector serves and in what state it is.
func (s *Service) Chosen(ctx context.Context) (Chosen, error) {
	set, meta, err := s.store.Fresh(ctx)
	if err != nil {
		return Chosen{}, err
	}
	out := Chosen{State: StateNotInstalled, Version: meta.Version, ChangedAt: meta.UpdatedAt, ChangedBy: meta.UpdatedBy}
	if !meta.Stored {
		return out, nil
	}
	var org *Organization
	id, idErr := shared.IDFromString(set.TenantID)
	if idErr == nil {
		org = &Organization{ID: id}
		st, err := s.orgs.OrganizationState(ctx, id)
		switch {
		case errors.Is(err, shared.ErrNotFound):
		case err != nil:
			return Chosen{}, fmt.Errorf("read the organization: %w", err)
		default:
			org.Name, org.Status = st.Name, string(st.Status)
		}
	}
	if !set.Named || org == nil {
		out.State = StateNotChosen
		if org != nil && org.Status != "" {
			out.Previous, out.State = org, StatePreviouslyUsed
		}
		return out, nil
	}
	out.Organization = org
	switch {
	case org.Status == "":
		out.State = StateOrganizationDeleted
	case org.Status != string(tenant.OrganizationActive):
		out.State = StateOrganizationSuspended
	default:
		_, err := s.Sensor(ctx, id)
		var un *ErrUnavailable
		switch {
		case err == nil:
			out.State = StateRunning
		case !errors.As(err, &un):
			return Chosen{}, err
		case un.Reason == ReasonOffline:
			out.State = StateLostConnection
		default:
			out.State = StateWaiting
		}
	}
	return out, nil
}

// CheckChoose reports whether Choose would accept the request, so a caller
// can refuse it before it writes any record of the change.
func (s *Service) CheckChoose(ctx context.Context, org *shared.ID, version int) error {
	if org != nil {
		active, err := s.active(ctx, *org)
		if err != nil {
			return err
		}
		if !active {
			return fmt.Errorf("%w: choose an existing, active organization", shared.ErrValidation)
		}
	}
	_, meta, err := s.store.Fresh(ctx)
	if err != nil {
		return err
	}
	if meta.Version != version {
		return platformsetting.ErrVersionConflict
	}
	return nil
}

// Choose names the organization the connector serves, or none (nil). The
// setting is written first, so the previous organization gets no key from
// then on; its connector is then retired. version is the one the caller read;
// by is the platform administrator. The caller authorizes and audits.
func (s *Service) Choose(ctx context.Context, org *shared.ID, version int, by shared.ID) (Change, error) {
	if err := s.CheckChoose(ctx, org, version); err != nil {
		return Change{}, err
	}
	cur, meta, err := s.store.Fresh(ctx)
	if err != nil {
		return Change{}, err
	}
	if meta.Version != version {
		return Change{}, platformsetting.ErrVersionConflict
	}
	now := s.now().UTC()
	next := cur
	next.Named, next.NamedBy, next.NamedAt = org != nil, by.String(), &now
	var change Change
	change.Next = org
	// Another organization or none: the recorded token and connector go. With
	// none, TenantID stays as the one that used it before.
	drop := org == nil || org.String() != cur.TenantID
	if prev, err := shared.IDFromString(cur.TenantID); err == nil && drop {
		// Whoever had it loses it.
		if cur.Named {
			change.Previous = &prev
		}
		// SECURITY: a connector whose id leaves the setting is retired, also
		// one whose organization only "used it before". Otherwise it stays a
		// trusted sensor of that organization on the platform's host.
		if sid, err := shared.IDFromString(cur.SensorID); err == nil {
			change.Previous, change.Sensor = &prev, &sid
		}
	}
	if drop {
		next.TokenID, next.SensorID, next.DesignatedAt, next.ExpiresAt = "", "", nil, time.Time{}
	}
	if org != nil {
		next.TenantID = org.String()
	}
	if _, err := s.store.Put(ctx, next, meta.Version, by); err != nil {
		return Change{}, err
	}
	if change.Previous != nil && change.Sensor != nil && s.retirer != nil {
		change.RetireError = s.retirer.RetireConnector(context.WithoutCancel(ctx), *change.Previous, *change.Sensor, by)
	}
	return change, nil
}
