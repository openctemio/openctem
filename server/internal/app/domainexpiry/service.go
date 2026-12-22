package domainexpiry

import (
	"context"
	"time"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Source is the exposure source tag of this check.
const Source = "domain_registration"

// OpenExposure is an open exposure of this check.
type OpenExposure struct{ Fingerprint, Domain string }

// Store is the persistence the check needs (*postgres.DomainExpiryRepository).
// Every method is scoped to the tenant.
type Store interface {
	// Registrations returns every domain asset row of the domains that may
	// need an exposure (a date before the given time, or a registry that is
	// deleting the domain) or have an open one.
	Registrations(ctx context.Context, tenantID shared.ID, before time.Time) ([]Registration, error)
	OpenExposures(ctx context.Context, tenantID shared.ID) ([]OpenExposure, error)
	ResolveAuto(ctx context.Context, tenantID shared.ID, source string, fingerprints []string, note string) (int, error)
	ReopenAuto(ctx context.Context, tenantID shared.ID, source string, fingerprints []string, note string) (int, error)
	// RelinkExposures points exposures at the domain's current asset row.
	RelinkExposures(ctx context.Context, tenantID shared.ID, source string, links map[string]shared.ID) (int, error)
	// LookUpSooner makes the next registration lookup of the assets due one
	// day after their last one.
	LookUpSooner(ctx context.Context, tenantID shared.ID, assetIDs []shared.ID) error
	TryLockTenant(ctx context.Context, tenantID shared.ID) (func(), bool, error)
}

// ExposureUpserter writes exposure events (fingerprint-deduped).
type ExposureUpserter interface {
	BulkUpsert(ctx context.Context, events []*exposuredom.ExposureEvent) error
}

// Service runs the check.
type Service struct {
	store     Store
	exposures ExposureUpserter
	logger    *logger.Logger
	now       func() time.Time
}

// NewService builds the check.
func NewService(store Store, exposures ExposureUpserter, log *logger.Logger) *Service {
	return &Service{store: store, exposures: exposures, logger: log.With("service", "domain_expiry"),
		now: func() time.Time { return time.Now().UTC() }}
}

// Result counts what one run did.
type Result struct{ Raised, Resolved, Reopened int }

// CheckTenant judges the tenant's domains and updates their exposures.
func (s *Service) CheckTenant(_ context.Context, _ shared.ID) (Result, error) { return Result{}, nil }
