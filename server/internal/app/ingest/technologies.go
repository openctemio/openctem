package ingest

// Asset technologies (docs/rfcs/RFC-112-asset-technologies.md): set
// reconciliation decides which technologies an asset shows; this adds what
// the report knew about them (category, confidence, source, last seen).
// Best-effort: a failure is logged and never fails the report.

import (
	"context"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SetTechnologyRepository wires the asset technology store. Unwired,
// reports keep working and record no technologies.
func (s *Service) SetTechnologyRepository(repo assettech.Repository) {
	s.techs = repo
}

// recordTechnologies adds what the report knew about the technologies of
// the assets it was allowed to write (the tool's category, confidence and
// the source). Set reconciliation, which ran just before, decided which
// technologies each asset shows; this never adds one.
func (s *Service) recordTechnologies(ctx context.Context, tenantID shared.ID, scope *alterScope,
	src attributeSource, observedAt time.Time, report *ctis.Report, assetMap map[string]shared.ID,
) {
	if s.techs == nil || report == nil || len(assetMap) == 0 {
		return
	}
	source := src.name
	if report.Tool != nil && report.Tool.Name != "" {
		source = report.Tool.Name
	}
	// A template scanner reports the technologies its matches prove
	// (info_facts.go), not the asset's whole fingerprint: its detections
	// never take a row over from a fingerprinting probe.
	secondary := report.Tool != nil && templateScanner(report.Tool.Name)
	if observedAt.IsZero() || observedAt.After(time.Now()) {
		observedAt = time.Now()
	}
	var techs []assettech.Technology
	for i := range report.Assets {
		a := &report.Assets[i]
		id, ok := assetMap[a.ID]
		if !ok || id.IsZero() || !scope.allowedAsset(id) {
			continue
		}
		obs := technologyObservations(id, a, source, observedAt)
		if len(obs) == 0 {
			continue
		}
		if secondary {
			for k := range obs {
				obs[k].Secondary = true
			}
		}
		if room := assettech.MaxPerReport - len(techs); len(obs) > room {
			obs = obs[:room]
		}
		techs = append(techs, obs...)
		if len(techs) >= assettech.MaxPerReport {
			break
		}
	}
	if len(techs) == 0 {
		return
	}
	if err := s.techs.Enrich(ctx, tenantID, techs); err != nil {
		s.logger.Warn("asset technologies not recorded", "tenant_id", tenantID.String(), "error", logger.SanitizeError(err))
	}
}

// technologyObservations reads the technologies a CTIS asset states: the
// typed list (with the tool's categories, confidence and CPE), at most
// assettech.MaxPerAsset, each sanitized and classified. properties carry no
// meaning in CTIS 2.0.
func technologyObservations(id shared.ID, a *ctis.Asset, source string, seen time.Time) []assettech.Technology {
	out := make([]assettech.Technology, 0, len(a.Technologies))
	add := func(t assettech.Technology, ok bool) bool {
		if ok {
			out = append(out, t)
		}
		return len(out) < assettech.MaxPerAsset
	}
	for _, rt := range reportTechnologies(a) {
		t := rt.Technology
		tech, ok := assettech.Observation(id, t.Name, t.Version, t.Categories, t.Confidence, source, seen)
		if !add(tech.WithCPE(t.CPE), ok) {
			return out
		}
	}
	return out
}
