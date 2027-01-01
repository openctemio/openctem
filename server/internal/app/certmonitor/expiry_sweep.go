package certmonitor

// Stored certificate expiries (docs/architecture/easm.md, "Certificate
// exposures per host"). A producer judges a certificate's date only when it
// reads the certificate. A host that is not read again would stay "expiring
// soon" after the date passed, so a daily step judges the stored end dates.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Notes of the transitions the step records.
const (
	NewerCertificateNote = "Resolved automatically: a newer certificate was seen for this host."
	ExpiryPassedNote     = "Resolved automatically: the certificate has expired, see the expired certificate exposure."
	reraisedExpiredNote  = "Reopened automatically: the certificate last seen for this host has expired."
)

// reconSource is the source of the certificates a scan read from the host
// (exposurebridge.SourceReconScan).
const reconSource = "recon_scan"

// detailDomain is the exposure detail that names the host.
const detailDomain = "domain"

const expiryBatch = 200

// ExpiryStore reads what the step needs (*postgres.ExposureRepository).
// Every method but the first is scoped to one organization.
type ExpiryStore interface {
	ExpiringCertificateTenants(ctx context.Context) ([]shared.ID, error)
	// ExpiringCertificates lists open certificate_expiring exposures after
	// the id, in id order.
	ExpiringCertificates(ctx context.Context, tenantID, after shared.ID, limit int) ([]shared.ID, error)
	// ServedCertificateNotAfters are the end dates of the certificates the
	// asset was seen serving.
	ServedCertificateNotAfters(ctx context.Context, tenantID, assetID shared.ID) ([]string, error)
	// LoggedCertificateNotAfters are the end dates Certificate Transparency
	// showed for the name.
	LoggedCertificateNotAfters(ctx context.Context, tenantID shared.ID, name string) ([]string, error)
}

// ExpiryResolver resolves open exposures of one source by fingerprint
// (*postgres.EASMDNSRepository).
type ExpiryResolver interface {
	ResolveAuto(ctx context.Context, tenantID shared.ID, source string, fingerprints []string, note string) (int, error)
}

// ModuleGuard says which modules an organization switched off
// (*module.ModuleService).
type ModuleGuard interface {
	TenantDisabledModules(ctx context.Context, tenantID string) map[string]bool
}

// ExpirySweep moves certificate_expiring exposures whose end date passed.
type ExpirySweep struct {
	store    ExpiryStore
	events   exposuredom.Repository
	history  exposuredom.StateHistoryRepository
	writer   ExposureUpserter
	resolver ExpiryResolver
	modules  ModuleGuard
	now      func() time.Time
}

// SetModuleGuard skips organizations that switched attack surface off.
func (s *ExpirySweep) SetModuleGuard(g ModuleGuard) { s.modules = g }

// NewExpirySweep builds the step.
func NewExpirySweep(store ExpiryStore, events exposuredom.Repository, history exposuredom.StateHistoryRepository,
	writer ExposureUpserter, resolver ExpiryResolver,
) *ExpirySweep {
	return &ExpirySweep{store: store, events: events, history: history, writer: writer, resolver: resolver, now: time.Now}
}

// Sweep judges every organization's stored expiries and returns how many
// exposures it resolved. Running it again does nothing more.
func (s *ExpirySweep) Sweep(ctx context.Context) (int, error) {
	tenants, err := s.store.ExpiringCertificateTenants(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	var failed []error
	for _, tenantID := range tenants {
		if s.modules != nil && s.modules.TenantDisabledModules(ctx, tenantID.String())[moduledom.ModuleAttackSurface] {
			continue
		}
		n, err := s.sweepTenant(ctx, tenantID)
		total += n
		if err != nil {
			failed = append(failed, fmt.Errorf("tenant %s: %w", tenantID.String(), err))
		}
	}
	return total, errors.Join(failed...)
}

func (s *ExpirySweep) sweepTenant(ctx context.Context, tenantID shared.ID) (int, error) {
	total := 0
	var after shared.ID
	// One exposure that cannot be judged must not keep the later ones from
	// being judged, today or on any later day.
	var failed []error
	for {
		ids, err := s.store.ExpiringCertificates(ctx, tenantID, after, expiryBatch)
		if err != nil || len(ids) == 0 {
			return total, errors.Join(append(failed, err)...)
		}
		for _, id := range ids {
			if err := ctx.Err(); err != nil {
				return total, errors.Join(append(failed, err)...)
			}
			n, err := s.judge(ctx, tenantID, id)
			total += n
			if err != nil {
				failed = append(failed, fmt.Errorf("exposure %s: %w", id.String(), err))
			}
		}
		after = ids[len(ids)-1]
	}
}

func (s *ExpirySweep) judge(ctx context.Context, tenantID, id shared.ID) (int, error) {
	ev, err := s.events.GetByTenantAndID(ctx, tenantID, id)
	if err != nil {
		return 0, err
	}
	stored, _ := ev.Details()["not_after"].(string)
	notAfter := parseCRTTime(stored)
	if notAfter.IsZero() {
		return 0, nil
	}
	now := s.now().UTC()
	newer, err := s.hasNewerCertificate(ctx, ev, notAfter, now)
	if err != nil {
		return 0, err
	}
	if newer {
		return s.resolver.ResolveAuto(ctx, tenantID, ev.Source(), []string{ev.Fingerprint()}, NewerCertificateNote)
	}
	if notAfter.After(now) {
		return 0, nil
	}
	// Raise before resolving: a run that stops in between finds the
	// expiring exposure still open and finishes the move.
	if err := s.raiseExpired(ctx, ev, notAfter); err != nil {
		return 0, err
	}
	return s.resolver.ResolveAuto(ctx, tenantID, ev.Source(), []string{ev.Fingerprint()}, ExpiryPassedNote)
}

// hasNewerCertificate reports a certificate of the host that ends later
// than the stored one and has not ended. What a scan read from the host is
// answered only by what the host served; a Certificate Transparency
// exposure also by a newer logged certificate.
func (s *ExpirySweep) hasNewerCertificate(ctx context.Context, ev *exposuredom.ExposureEvent, notAfter, now time.Time) (bool, error) {
	var dates []string
	if id := ev.AssetID(); id != nil {
		served, err := s.store.ServedCertificateNotAfters(ctx, ev.TenantID(), *id)
		if err != nil {
			return false, err
		}
		dates = served
	}
	if name, _ := ev.Details()[detailDomain].(string); name != "" && ev.Source() == Source {
		logged, err := s.store.LoggedCertificateNotAfters(ctx, ev.TenantID(), strings.ToLower(name))
		if err != nil {
			return false, err
		}
		dates = append(dates, logged...)
	}
	for _, d := range dates {
		if t := parseCRTTime(d); t.After(notAfter) && t.After(now) {
			return true, nil
		}
	}
	return false, nil
}

// SetExpiryResolver lets a sweep close a host's expiry exposures once
// Certificate Transparency shows a newer certificate (nil: they stay until
// the daily step judges their date).
func (s *Service) SetExpiryResolver(r ExpiryResolver) { s.renewed = r }

// resolveRenewed resolves the expiring and expired exposures of the hosts
// this sweep saw with a certificate valid beyond the window. Best effort.
func (s *Service) resolveRenewed(ctx context.Context, tenantID shared.ID, found []rootFinds) {
	if s.renewed == nil {
		return
	}
	var fps []string
	for _, f := range found {
		for _, host := range f.d.healthy {
			for _, k := range []struct {
				typ   exposuredom.EventType
				title string
			}{
				{exposuredom.EventTypeCertificateExpiring, "TLS certificate expiring soon: " + host},
				{exposuredom.EventTypeCertificateExpired, "TLS certificate expired: " + host},
			} {
				fps = append(fps, exposuredom.Fingerprint(tenantID.String(), k.typ.String(), k.title, Source, "",
					map[string]any{detailDomain: host}))
			}
		}
	}
	if len(fps) == 0 {
		return
	}
	if _, err := s.renewed.ResolveAuto(ctx, tenantID, Source, fps, NewerCertificateNote); err != nil {
		s.logger.Warn("ct sweep: renewed certificates not resolved", "tenant_id", tenantID.String(), "error", err)
	}
}

// expiredTitle is the title the producer of the expiring exposure gives an
// expired one, so both name the same exposure.
func expiredTitle(expiring string) string {
	for _, p := range [][2]string{
		{"TLS certificate expiring soon: ", "TLS certificate expired: "},
		{"Certificate expiring soon: ", "Certificate expired: "},
		{"TLS certificate expiring soon on ", "Expired TLS certificate on "},
	} {
		if rest, ok := strings.CutPrefix(expiring, p[0]); ok {
			return p[1] + rest
		}
	}
	return ""
}

// raiseExpired raises "expired, check again" from a stored expiring
// exposure. An expired one that already exists is left to the person who
// decided it; only the platform's own resolution is reopened.
func (s *ExpirySweep) raiseExpired(ctx context.Context, from *exposuredom.ExposureEvent, notAfter time.Time) error {
	title := expiredTitle(from.Title())
	if title == "" {
		return fmt.Errorf("unknown certificate exposure title %q", from.Title())
	}
	details := map[string]any{}
	for k, v := range from.Details() {
		details[k] = v
	}
	delete(details, "days_remaining")
	severity := exposuredom.SeverityMedium
	if from.Source() == reconSource {
		severity = exposuredom.SeverityHigh
	}
	ev, err := exposuredom.NewExposureEvent(from.TenantID(), exposuredom.EventTypeCertificateExpired,
		severity, title, from.Source(), details)
	if err != nil {
		return err
	}
	ev.UpdateDescription(fmt.Sprintf(
		"The certificate last seen for this host expired on %s and has not been read again since. "+
			"Check it again: renew it if the host still serves it, or retire the name.", notAfter.Format("2006-01-02")))
	ev.SetAssetID(from.AssetID())
	if from.Source() == Source {
		host, _ := details[detailDomain].(string)
		ev.UseFingerprint(ctFingerprint(from.TenantID(), ev, host))
	}

	existing, err := s.events.GetByFingerprint(ctx, ev.TenantID(), ev.Fingerprint())
	if err != nil && !exposuredom.IsExposureEventNotFound(err) {
		return err
	}
	if existing == nil {
		return s.writer.BulkUpsert(ctx, []*exposuredom.ExposureEvent{ev})
	}
	if existing.State() != exposuredom.StateResolved || existing.ResolvedBy() != nil {
		return nil
	}
	if err := existing.Reactivate(); err != nil {
		return err
	}
	if err := s.events.Update(ctx, existing); err != nil {
		return err
	}
	h, err := exposuredom.NewStateHistory(existing.ID(), exposuredom.StateResolved, exposuredom.StateActive, nil, reraisedExpiredNote)
	if err != nil {
		return err
	}
	return s.history.Create(ctx, h)
}
