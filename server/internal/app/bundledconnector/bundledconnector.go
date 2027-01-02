// Package bundledconnector is the Tenable.sc connector an installation runs
// next to the platform, for the one organization the platform owner names
// ("This platform" in the integration dialog). It is an organization sensor
// of that organization: the
// installer issues an organization enrollment token (bootstrap-admin
// connector-token) and records its id here; the sensor that enrolls with it is
// designated as the installation's own bundled connector, with an audited,
// trusted connector grant that allows credentials. Only that sensor receives
// the Tenable.sc API keys an organization enters in the console, sealed per
// job (contract secretref connector_key), and only while that organization is
// the named one and active. The installer names the organization of an
// installation that has exactly one; afterwards only a platform owner names
// another, or none. Every other organization uses a connector of its own.
//
// No shared-sensor rule is involved or changed: the connector is never a
// shared sensor.
//
// Design: docs/architecture/tenable-sc-connector.md, "This platform".
package bundledconnector

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SettingKey is the platform setting that records the bundled connector.
const SettingKey = "connector.tenable_sc_bundled"

// ToolName is the tool the bundled connector reports.
const ToolName = "tenable_sc"

// Reasons "This platform" is not available. The dialog shows one line for
// each; the API refuses with the same reason.
const (
	ReasonNotInstalled = "not_installed"
	ReasonNotEnrolled  = "not_enrolled"
	ReasonOffline      = "offline"
	// ReasonNotOffered is the answer to every organization that is not the
	// named, active one: it does not say whether another one is named.
	ReasonNotOffered = "not_offered"
)

// ErrNotNamed refuses the installer's token for an organization the platform
// owner did not name.
var ErrNotNamed = errors.New("\"This platform\" is not set to this organization: choose the organization in the admin console, platform sensors")

// Setting is who the connector serves, what the installer recorded and what
// designation found. TenantID without Named is the organization that used it
// before: it serves nobody.
type Setting struct {
	TokenID      string     `json:"token_id"`
	TenantID     string     `json:"tenant_id"`
	ExpiresAt    time.Time  `json:"expires_at"`
	SensorID     string     `json:"sensor_id,omitempty"`
	DesignatedAt *time.Time `json:"designated_at,omitempty"`
	Named        bool       `json:"named"`
	// NamedBy is the platform administrator who last chose; empty when the
	// installer named the only organization.
	NamedBy string     `json:"named_by,omitempty"`
	NamedAt *time.Time `json:"named_at,omitempty"`
}

// mayRecordToken says whether the installer may record a token for tenantID:
// the named organization, or the first one of an installation nobody chose
// for yet.
func (s Setting) mayRecordToken(tenantID string) bool {
	if s.Named {
		return s.TenantID == tenantID
	}
	return s.NamedBy == ""
}

// Availability says whether an organization may use "This platform".
type Availability struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	// SensorID is the designated connector, when there is one.
	SensorID string `json:"sensor_id,omitempty"`
}

// ErrUnavailable is the refusal of "This platform".
type ErrUnavailable struct{ Reason string }

func (e *ErrUnavailable) Error() string {
	switch e.Reason {
	case ReasonNotOffered:
		return "this platform's Tenable.sc connector is not offered to your organization: connect Tenable.sc through a connector of your own"
	case ReasonOffline:
		return "the platform's Tenable.sc connector is not running"
	case ReasonNotEnrolled:
		return "the platform's Tenable.sc connector has not enrolled yet"
	default:
		return "this installation does not run a Tenable.sc connector of its own"
	}
}

// Code is the API error code.
func (e *ErrUnavailable) Code() string { return "PLATFORM_CONNECTOR_UNAVAILABLE" }

// DomainError is the refusal as an API error (conflict).
func (e *ErrUnavailable) DomainError() error {
	return shared.NewDomainError(e.Code(), e.Error(), shared.ErrConflict)
}

// Pairings finds the sensor that enrolled with an organization enrollment
// token (postgres.SensorPairingRepository).
type Pairings interface {
	SensorEnrolledWithToken(ctx context.Context, tenantID, tokenID shared.ID) (*shared.ID, error)
}

// Sensors reads an organization's sensor.
type Sensors interface {
	GetByTenantAndID(ctx context.Context, tenantID, id shared.ID) (*sensordom.Sensor, error)
}

// Grants reads and writes a sensor's grant (postgres.SensorGrantRepository).
type Grants interface {
	Get(ctx context.Context, tenantID, sensorID shared.ID) (*sensordom.Grant, error)
	Update(ctx context.Context, g *sensordom.Grant) (bool, error)
}

// Organizations reads an organization's name and status
// (postgres.TenantRepository); shared.ErrNotFound when there is none.
type Organizations interface {
	OrganizationState(ctx context.Context, id shared.ID) (tenant.OrganizationState, error)
}

// Auditor writes the organization's audit log.
type Auditor interface {
	LogEvent(ctx context.Context, actx auditapp.AuditContext, event auditapp.AuditEvent) error
}

// Service designates the bundled connector and answers availability.
type Service struct {
	store    *consolesetting.Store[Setting]
	pairings Pairings
	sensors  Sensors
	grants   Grants
	orgs     Organizations
	audit    Auditor
	retirer  Retirer
	logger   *logger.Logger
	now      func() time.Time
}

// NewService returns the service.
func NewService(settings platformsetting.Repository, pairings Pairings, sensors Sensors, grants Grants,
	orgs Organizations, audit Auditor, log *logger.Logger) *Service {
	return &Service{store: consolesetting.NewStore[Setting](settings, SettingKey), pairings: pairings, sensors: sensors,
		grants: grants, orgs: orgs, audit: audit, logger: log.With("service", "bundled_connector"), now: time.Now}
}

// RegisterToken records the installer's enrollment token for the bundled
// connector of tenantID (bootstrap-admin connector-token), and names that
// organization when nobody has chosen yet; ErrNotNamed otherwise. The caller
// makes sure the installation has exactly one organization before the first
// naming. A new token
// replaces an earlier one; a designated connector stays designated until a
// sensor enrolls with the new token.
func RegisterToken(ctx context.Context, settings platformsetting.Repository, tenantID, tokenID shared.ID, expiresAt time.Time) error {
	store := consolesetting.NewStore[Setting](settings, SettingKey)
	for range 5 {
		cur, meta, err := store.Fresh(ctx)
		if err != nil {
			return err
		}
		if !cur.mayRecordToken(tenantID.String()) {
			return ErrNotNamed
		}
		now := time.Now().UTC()
		next := Setting{TokenID: tokenID.String(), TenantID: tenantID.String(), ExpiresAt: expiresAt.UTC(), Named: true, NamedAt: &now}
		if meta.Stored && cur.TenantID == tenantID.String() {
			next.SensorID, next.DesignatedAt = cur.SensorID, cur.DesignatedAt
			if cur.Named {
				next.NamedBy, next.NamedAt = cur.NamedBy, cur.NamedAt
			}
		}
		_, err = store.Put(ctx, next, meta.Version, shared.ID{})
		if errors.Is(err, platformsetting.ErrVersionConflict) {
			continue
		}
		return err
	}
	return platformsetting.ErrVersionConflict
}

// Availability answers whether tenantID may use "This platform" now,
// designating the connector when it has just enrolled.
func (s *Service) Availability(ctx context.Context, tenantID shared.ID) (Availability, error) {
	sn, err := s.Sensor(ctx, tenantID)
	var un *ErrUnavailable
	switch {
	case errors.As(err, &un):
		a := Availability{Reason: un.Reason}
		if sn != nil {
			a.SensorID = sn.ID.String()
		}
		return a, nil
	case err != nil:
		return Availability{}, err
	}
	return Availability{Available: true, SensorID: sn.ID.String()}, nil
}

// Sensor is tenantID's bundled connector, active and reporting the
// connector's tool, or *ErrUnavailable (with the sensor when it exists but
// is offline).
func (s *Service) Sensor(ctx context.Context, tenantID shared.ID) (*sensordom.Sensor, error) {
	// Fresh: the installer writes the setting from another process.
	set, meta, err := s.store.Fresh(ctx)
	if err != nil {
		return nil, err
	}
	if !meta.Stored {
		return nil, &ErrUnavailable{Reason: ReasonNotInstalled}
	}
	if !set.Named || set.TenantID != tenantID.String() {
		return nil, &ErrUnavailable{Reason: ReasonNotOffered}
	}
	active, err := s.active(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, &ErrUnavailable{Reason: ReasonNotOffered}
	}
	if set.TokenID == "" {
		return nil, &ErrUnavailable{Reason: ReasonNotInstalled}
	}
	sid, err := s.designated(ctx, tenantID, set)
	if err != nil {
		return nil, err
	}
	if sid == nil {
		return nil, &ErrUnavailable{Reason: ReasonNotEnrolled}
	}
	sn, err := s.sensors.GetByTenantAndID(ctx, tenantID, *sid)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return nil, &ErrUnavailable{Reason: ReasonNotEnrolled}
		}
		return nil, err
	}
	if !runsConnector(sn) {
		return sn, &ErrUnavailable{Reason: ReasonOffline}
	}
	return sn, nil
}

// IsBundled reports whether sensorID is tenantID's designated bundled
// connector and tenantID is the named, active organization. It is the gate
// of the connector key: false on any doubt.
func (s *Service) IsBundled(ctx context.Context, tenantID, sensorID shared.ID) bool {
	if s == nil {
		return false
	}
	// Read fresh: this gates a credential, a cached designation must not.
	set, meta, err := s.store.Fresh(ctx)
	if err != nil || !meta.Stored || !set.Named || set.TenantID != tenantID.String() {
		return false
	}
	if active, err := s.active(ctx, tenantID); err != nil || !active {
		return false
	}
	sn, err := s.sensors.GetByTenantAndID(ctx, tenantID, sensorID)
	return set.SensorID != "" && set.SensorID == sensorID.String() &&
		err == nil && sn != nil && !sn.IsShared() && sn.TenantID != nil && sn.TenantID.Equals(tenantID)
}

// active says whether the organization exists and is active.
func (s *Service) active(ctx context.Context, tenantID shared.ID) (bool, error) {
	st, err := s.orgs.OrganizationState(ctx, tenantID)
	if errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the organization: %w", err)
	}
	return st.Status == tenant.OrganizationActive, nil
}

// designated returns the designated sensor, designating the one that
// enrolled with the recorded token when there is a new one.
func (s *Service) designated(ctx context.Context, tenantID shared.ID, set Setting) (*shared.ID, error) {
	tok, err := shared.IDFromString(set.TokenID)
	if err != nil {
		return nil, nil //nolint:nilerr // a malformed setting designates nothing
	}
	enrolled, err := s.pairings.SensorEnrolledWithToken(ctx, tenantID, tok)
	if err != nil {
		return nil, err
	}
	if enrolled != nil && enrolled.String() != set.SensorID {
		if err := s.designate(ctx, tenantID, *enrolled, tok); err != nil {
			return nil, err
		}
		return enrolled, nil
	}
	if set.SensorID == "" {
		return nil, nil
	}
	id, err := shared.IDFromString(set.SensorID)
	if err != nil {
		return nil, nil //nolint:nilerr // a malformed setting designates nothing
	}
	return &id, nil
}

// designate makes sensorID the bundled connector: its grant becomes the
// connector grant (connector jobs of the Tenable.sc tool, trusted, may
// receive credentials), the setting names it, and the organization's audit
// log says so (critical). A concurrent designation wins; this one retries.
func (s *Service) designate(ctx context.Context, tenantID, sensorID, tokenID shared.ID) error {
	sn, err := s.sensors.GetByTenantAndID(ctx, tenantID, sensorID)
	if err != nil {
		return fmt.Errorf("read the enrolled connector: %w", err)
	}
	if sn.IsShared() || sn.TenantID == nil || !sn.TenantID.Equals(tenantID) {
		return nil
	}
	g, err := s.grants.Get(ctx, tenantID, sensorID)
	if err != nil {
		return fmt.Errorf("read the enrolled connector's grant: %w", err)
	}
	next := connectorGrant(*g)
	if err := next.Normalize(); err != nil {
		return fmt.Errorf("connector grant: %w", err)
	}
	if ok, err := s.grants.Update(ctx, &next); err != nil {
		return fmt.Errorf("write the connector grant: %w", err)
	} else if !ok {
		return errors.New("the connector's grant changed meanwhile; designation retried at the next request")
	}
	for range 5 {
		cur, meta, err := s.store.Fresh(ctx)
		if err != nil {
			return err
		}
		if !cur.Named || cur.TokenID != tokenID.String() || cur.TenantID != tenantID.String() {
			return nil // another token or another organization meanwhile
		}
		now := s.now().UTC()
		cur.SensorID, cur.DesignatedAt = sensorID.String(), &now
		_, err = s.store.Put(ctx, cur, meta.Version, shared.ID{})
		if errors.Is(err, platformsetting.ErrVersionConflict) {
			continue
		}
		if err != nil {
			return err
		}
		s.logger.Info("bundled Tenable.sc connector designated", "tenant_id", tenantID.String(), "sensor_id", sensorID.String())
		s.auditDesignation(ctx, tenantID, sn, tokenID)
		return nil
	}
	return platformsetting.ErrVersionConflict
}

// connectorGrant is the bundled connector's grant: Tenable.sc connector jobs
// only, trusted, allowed to receive credentials (the organization's
// Tenable.sc keys), no push ingest, no zones.
func connectorGrant(g sensordom.Grant) sensordom.Grant {
	g.Profile = sensordom.ProfileCustom
	g.TrustLevel = sensordom.TrustTrusted
	g.JobTypes = []string{"connector_sync", "connector_scan"}
	g.Tools = []string{ToolName}
	g.Capabilities = nil
	g.ZoneIDs = nil
	g.TierCeiling = sensordom.TierActive
	g.TargetNetwork = sensordom.TargetNetworkAny
	g.TargetCIDRs, g.TargetDomains = nil, nil
	g.AllowCredentials = true
	g.AllowPushIngest = false
	g.RemoteActions = []string{}
	return g
}

func (s *Service) auditDesignation(ctx context.Context, tenantID shared.ID, sn *sensordom.Sensor, tokenID shared.ID) {
	if s.audit == nil {
		return
	}
	ev := auditapp.NewSuccessEvent(auditdom.ActionSensorGrantChanged, auditdom.ResourceTypeSensor, sn.ID.String()).
		WithResourceName(sn.Name).
		WithMessage(fmt.Sprintf("Sensor '%s' designated as this installation's own Tenable.sc connector: connector jobs only, trusted, "+
			"may receive the Tenable.sc API keys entered for integrations placed on this platform", sn.Name)).
		WithSeverity(auditdom.SeverityCritical).
		WithMetadata("enrollment_token_id", tokenID.String()).
		WithMetadata("designation", "bundled_connector")
	actx := auditapp.AuditContext{TenantID: tenantID.String(), ActorEmail: "system: installer"}
	if err := s.audit.LogEvent(context.WithoutCancel(ctx), actx, ev); err != nil {
		s.logger.Error("audit the bundled connector designation", "error", logger.SanitizeError(err))
	}
}

func runsConnector(sn *sensordom.Sensor) bool {
	if sn == nil || sn.Status != sensordom.SensorStatusActive || sn.Reported.InstalledToolNames() == nil {
		return false
	}
	return slices.Contains(sn.EffectiveTools(), ToolName)
}
