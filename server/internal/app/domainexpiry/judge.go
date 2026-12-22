// Package domainexpiry turns the registration data of the organization's
// domains into exposures: domain_expiring and domain_expired
// (docs/specs/easm-domain-expiry.md, docs/architecture/easm-domain-expiry.md).
//
// It reads what registration lookups (lookup.rdap, run by sensors) and people
// stored on the domain assets and contacts nobody. A stored date alone never
// says that a registration ended: only the registry's own answer does.
package domainexpiry

import (
	"time"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Outcome is what one registration says today.
type Outcome string

// Outcomes.
const (
	// OutcomeUnknown: no readable date and no status that settles it.
	// Nothing is raised and nothing is resolved.
	OutcomeUnknown  Outcome = "unknown"
	OutcomeFine     Outcome = "fine"
	OutcomeExpiring Outcome = "expiring"
	OutcomeExpired  Outcome = "expired"
)

// Reason refines an outcome; it selects the exposure's sentence.
type Reason string

// Reasons.
const (
	// ReasonPassed: the date has passed, without proof that the
	// registration ended.
	ReasonPassed Reason = "passed"
	// ReasonReleasing: the registry is deleting the domain.
	ReasonReleasing Reason = "releasing"
	// ReasonUnregistered: the registry has no such domain any more.
	ReasonUnregistered Reason = "unregistered"
)

// Registration is the stored registration data of one domain asset.
type Registration struct {
	AssetID shared.ID
	Name    string
	// ExpiresAt is the asset's expiry date, whoever wrote it.
	ExpiresAt string
	// RegistryExpiresAt is the date the last registry answer itself gave.
	RegistryExpiresAt string
	// Statuses are the registry's statuses of the domain (RFC 8056).
	Statuses []string
	// LookupStatus says why the last lookup brought no registration.
	LookupStatus string
	// LookedUpAt is when the last registration lookup answered; zero when
	// none did.
	LookedUpAt time.Time
}

// Verdict is the judgement of one registration.
type Verdict struct {
	Outcome  Outcome
	Severity exposuredom.Severity
	Reason   Reason
	// EndsAt is the date judged; zero when none is known.
	EndsAt time.Time
}

// Judge applies the rules to one registration.
func Judge(_ Registration, _ time.Time) Verdict { return Verdict{} }
