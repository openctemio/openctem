package domainexpiry

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stage"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Source is the exposure source tag of this check.
const Source = "domain_registration"

// AutoResolveNote marks exposures this check resolved, so it only ever
// reopens its own resolutions.
const AutoResolveNote = "Resolved automatically: the domain registration no longer shows this."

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
func (s *Service) CheckTenant(ctx context.Context, tenantID shared.ID) (Result, error) {
	var res Result
	if tenantID.IsZero() {
		return res, fmt.Errorf("%w: tenant ID is required", shared.ErrValidation)
	}
	release, ok, err := s.store.TryLockTenant(ctx, tenantID)
	if err != nil || !ok {
		return res, err // not ok: another instance is checking this tenant
	}
	defer release()

	now := s.now()
	open, err := s.store.OpenExposures(ctx, tenantID)
	if err != nil {
		return res, err
	}
	regs, err := s.store.Registrations(ctx, tenantID, now.Add(Window))
	if err != nil {
		return res, err
	}

	verdicts := judgeDomains(regs, now)
	var (
		raise  []*exposuredom.ExposureEvent
		fps    []string
		assets []shared.ID
		links  = map[string]shared.ID{}
	)
	for domain, d := range verdicts {
		if d.Outcome != OutcomeExpiring && d.Outcome != OutcomeExpired {
			continue
		}
		ev, err := event(tenantID, domain, d)
		if err != nil {
			return res, err
		}
		raise = append(raise, ev)
		fps = append(fps, ev.Fingerprint())
		assets = append(assets, d.assetID)
		links[ev.Fingerprint()] = d.assetID
	}
	var clear []string
	for _, o := range open {
		d, judged := verdicts[o.Domain]
		if _, raised := links[o.Fingerprint]; judged && !raised && d.Outcome != OutcomeUnknown {
			clear = append(clear, o.Fingerprint)
		}
	}

	if len(raise) > 0 {
		if err := s.exposures.BulkUpsert(ctx, raise); err != nil {
			return res, fmt.Errorf("upsert domain expiry exposures: %w", err)
		}
		res.Raised = len(raise)
		if _, err := s.store.RelinkExposures(ctx, tenantID, Source, links); err != nil {
			return res, err
		}
		if res.Reopened, err = s.store.ReopenAuto(ctx, tenantID, Source, fps, AutoResolveNote); err != nil {
			return res, err
		}
		if err := s.store.LookUpSooner(ctx, tenantID, assets); err != nil {
			return res, err
		}
	}
	if len(clear) > 0 {
		if res.Resolved, err = s.store.ResolveAuto(ctx, tenantID, Source, clear, AutoResolveNote); err != nil {
			return res, err
		}
	}
	if res != (Result{}) {
		s.logger.Info("domain expiry check complete", "tenant_id", tenantID.String(),
			"raised", res.Raised, "resolved", res.Resolved, "reopened", res.Reopened)
	}
	return res, nil
}

// domainVerdict is the judgement of one registered domain and the asset row
// it comes from.
type domainVerdict struct {
	Verdict
	assetID shared.ID
}

// judgeDomains judges each registered domain once. Several rows can spell one
// domain: the one with the newest lookup that says anything decides. A name
// below a registered domain, or a public suffix, has no registration.
func judgeDomains(regs []Registration, now time.Time) map[string]domainVerdict {
	regs = slices.Clone(regs)
	slices.SortFunc(regs, func(a, b Registration) int {
		if c := b.LookedUpAt.Compare(a.LookedUpAt); c != 0 {
			return c
		}
		return strings.Compare(a.AssetID.String(), b.AssetID.String())
	})
	out := map[string]domainVerdict{}
	for _, r := range regs {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Name)), ".")
		if root, ok := stage.RegistrableDomain(name); !ok || root != name {
			continue
		}
		if prev, ok := out[name]; ok && prev.Outcome != OutcomeUnknown {
			continue
		}
		out[name] = domainVerdict{Verdict: Judge(r, now), assetID: r.AssetID}
	}
	return out
}

// event builds the exposure of one domain. Its identity is the domain and the
// date: next year's expiry is another exposure, so a decision about this
// year's does not hide it.
func event(tenantID shared.ID, domain string, d domainVerdict) (*exposuredom.ExposureEvent, error) {
	day := ""
	if !d.EndsAt.IsZero() {
		day = d.EndsAt.Format(time.DateOnly)
	}
	typ, dateKey := exposuredom.EventTypeDomainExpiring, "expires_on"
	title := domain + " expires on " + day
	desc := "Renew " + domain + " at its registrar. When the registration ends, the domain stops working and anyone can register it later."
	if d.Reason == ReasonPassed {
		title = domain + " passed its expiry date on " + day
		desc = "The expiry date of " + domain + " has passed. Renew it at its registrar now: most registries still allow it for some weeks."
	}
	if d.Outcome == OutcomeExpired {
		typ, title = exposuredom.EventTypeDomainExpired, domain+" expired"
		desc = "Ask the registrar to restore " + domain + " now. Once the registry releases it, anyone can register it and receive its mail and visitors."
		switch d.Reason {
		case ReasonReleasing:
			// A registry that had already renewed the domain shows a date
			// far ahead: it is not when this registration ends.
			title, dateKey = domain+" is being released", "registry_date"
		case ReasonUnregistered:
			title = domain + " is no longer registered"
			desc = "The registry has no registration for " + domain + " any more, so anyone can register it and receive its mail and visitors. Register it again, or ask the registrar whether it can still be restored."
		}
	}
	details := map[string]any{"domain": domain}
	if day != "" {
		details[dateKey] = day
	}
	if d.Reason != "" {
		details["reason"] = string(d.Reason)
	}
	ev, err := exposuredom.NewExposureEvent(tenantID, typ, d.Severity, title, Source, details)
	if err != nil {
		return nil, err
	}
	ev.UpdateDescription(desc)
	id := d.assetID
	ev.SetAssetID(&id)
	ev.UseFingerprint(exposuredom.Fingerprint(tenantID.String(), typ.String(), "registration ends "+day, Source, "",
		map[string]any{"domain": domain}))
	return ev, nil
}
