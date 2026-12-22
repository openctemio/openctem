// Package domainexpiry turns the registration data of the organization's
// domains into exposures: domain_expiring and domain_expired
// (docs/specs/easm-domain-expiry.md, docs/architecture/easm-domain-expiry.md).
//
// It reads what registration lookups (lookup.rdap, run by sensors) and people
// stored on the domain assets and contacts nobody. A stored date alone never
// says that a registration ended: only the registry's own answer does.
package domainexpiry

import (
	"slices"
	"strings"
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

// Reason refines an outcome. It selects the exposure's sentence
// (exposure.SummaryOf) and is shown among its details, so it is plain words.
type Reason string

// Reasons.
const (
	// ReasonPassed: the date has passed, without proof that the
	// registration ended.
	ReasonPassed Reason = "date passed"
	// ReasonReleasing: the registry is deleting the domain.
	ReasonReleasing Reason = "being released"
	// ReasonUnregistered: the registry has no such domain any more.
	ReasonUnregistered Reason = "not registered"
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

// The rules (docs/specs/easm-domain-expiry.md).
const (
	// Window is how long before the date an exposure is raised.
	Window = 30 * 24 * time.Hour
	// urgentWindow is when it becomes high.
	urgentWindow = 7 * 24 * time.Hour
	// settleTime is how long after the date a lookup must have been made to
	// prove that the registration ended: registries need some hours to
	// record a renewal made on the last day.
	settleTime = 24 * time.Hour
)

// lookupNotRegistered is the lookup status "the registry has no registration
// for this domain" (the rdap tool's rdap_status).
const lookupNotRegistered = "not_registered"

// Registry statuses the rules read (RFC 8056).
const (
	statusRedemption    = "redemption period"
	statusPendingDelete = "pending delete"
	statusAutoRenew     = "auto renew period"
)

// Judge applies the rules to one registration.
func Judge(r Registration, now time.Time) Verdict {
	registryDate, fromRegistry := parseDate(r.RegistryExpiresAt)
	date, known := registryDate, fromRegistry
	if !known {
		date, known = parseDate(r.ExpiresAt)
	}
	v := Verdict{Outcome: OutcomeUnknown, EndsAt: date}
	if r.hasStatus(statusRedemption) || r.hasStatus(statusPendingDelete) {
		v.Outcome, v.Severity, v.Reason = OutcomeExpired, exposuredom.SeverityCritical, ReasonReleasing
		return v
	}
	if !known {
		return v
	}
	left := date.Sub(now)
	switch {
	case left > Window:
		v.Outcome = OutcomeFine
		return v
	case left > urgentWindow:
		v.Outcome, v.Severity = OutcomeExpiring, exposuredom.SeverityMedium
		return v
	case left > 0:
		v.Outcome, v.Severity = OutcomeExpiring, exposuredom.SeverityHigh
		return v
	}
	if !r.LookedUpAt.Before(date.Add(settleTime)) {
		switch {
		case r.LookupStatus == lookupNotRegistered:
			v.Outcome, v.Severity, v.Reason = OutcomeExpired, exposuredom.SeverityCritical, ReasonUnregistered
			return v
		case fromRegistry && !r.hasStatus(statusAutoRenew):
			v.Outcome, v.Severity = OutcomeExpired, exposuredom.SeverityCritical
			return v
		}
	}
	v.Outcome, v.Severity, v.Reason = OutcomeExpiring, exposuredom.SeverityHigh, ReasonPassed
	return v
}

func (r Registration) hasStatus(want string) bool {
	return slices.ContainsFunc(r.Statuses, func(s string) bool { return strings.EqualFold(strings.TrimSpace(s), want) })
}

// oldestDate is before the first domain was registered: an earlier date is a
// placeholder (year 1, 1970), not an expiry date.
var oldestDate = time.Date(1985, 1, 1, 0, 0, 0, 0, time.UTC)

// parseDate reads a stored date: a time (RFC 3339) or a day.
func parseDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.Parse(layout, s); err == nil {
			if t = t.UTC(); t.After(oldestDate) {
				return t, true
			}
			break
		}
	}
	return time.Time{}, false
}
