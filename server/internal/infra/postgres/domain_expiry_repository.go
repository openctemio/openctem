package postgres

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/internal/app/domainexpiry"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// DomainExpiryRepository backs the domain registration expiry check
// (docs/architecture/easm-domain-expiry.md). Resolving, reopening and
// relinking exposures are shared with the other EASM checks.
type DomainExpiryRepository struct {
	*EASMDNSRepository
	exposures *ExposureRepository
}

var _ domainexpiry.Store = (*DomainExpiryRepository)(nil)

// NewDomainExpiryRepository creates the repository.
func NewDomainExpiryRepository(db *DB) *DomainExpiryRepository {
	return &DomainExpiryRepository{EASMDNSRepository: NewEASMDNSRepository(db), exposures: NewExposureRepository(db)}
}

// WithAlerts makes a reopened exposure announce itself.
func (r *DomainExpiryRepository) WithAlerts(a *EASMAlerter) *DomainExpiryRepository {
	r.EASMDNSRepository.WithAlerts(a)
	return r
}

// Registrations implements domainexpiry.Store.
func (r *DomainExpiryRepository) Registrations(context.Context, shared.ID, time.Time) ([]domainexpiry.Registration, error) {
	return nil, nil
}

// OpenExposures implements domainexpiry.Store.
func (r *DomainExpiryRepository) OpenExposures(context.Context, shared.ID) ([]domainexpiry.OpenExposure, error) {
	return nil, nil
}

// RelinkExposures implements domainexpiry.Store.
func (r *DomainExpiryRepository) RelinkExposures(ctx context.Context, tenantID shared.ID, source string, links map[string]shared.ID) (int, error) {
	return r.exposures.RelinkExposures(ctx, tenantID, source, links)
}

// LookUpSooner implements domainexpiry.Store.
func (r *DomainExpiryRepository) LookUpSooner(context.Context, shared.ID, []shared.ID) error {
	return nil
}

// TryLockTenant implements domainexpiry.Store.
func (r *DomainExpiryRepository) TryLockTenant(context.Context, shared.ID) (func(), bool, error) {
	return func() {}, true, nil
}
