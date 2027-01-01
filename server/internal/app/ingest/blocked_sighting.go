package ingest

// A blocked sighting does not reopen a closed finding
// (docs/architecture/held-findings.md, "A blocked sighting does not reopen").
//
// A match whose own stored answer is an edge protection's block page, or a
// rate-limit answer, does not show that a fix did not hold. The sighting is
// kept like any other (last seen, evidence); the finding stays closed, its
// timeline says why, and a later clean sighting reopens it.

import (
	"context"
	"slices"
	"time"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// blockedSightingRepo writes the timeline entry of the closed findings a
// blocked sighting left closed. Implemented by *postgres.FindingRepository.
type blockedSightingRepo interface {
	NoteSeenBehindBlockPage(ctx context.Context, tenantID shared.ID, reportID string,
		sightings []vulnerability.BlockedSighting) error
}

// blockedReasons returns the screen's reasons that show the answer was not
// the application's.
func blockedReasons(report *ctis.Report, f *ctis.Finding) []string {
	return slices.DeleteFunc(screenMatch(report, f).Reasons, func(r string) bool {
		return r != vulnerability.HoldEdgeBlockPage && r != vulnerability.HoldThrottledResponse
	})
}

// withoutBlockedSightings drops from fingerprints (those this report may
// reopen) the ones every result of the report naming them matched behind a
// block page or a rate-limit answer, and notes the sighting on those that
// are closed. One clean result of the same finding is enough to reopen it.
func (p *FindingProcessor) withoutBlockedSightings(ctx context.Context, tenantID shared.ID, report *ctis.Report,
	fingerprints []string, sighted map[string][]*ctis.Finding, observed map[string]time.Time) []string {
	kept := make([]string, 0, len(fingerprints))
	var blocked []vulnerability.BlockedSighting
	fallback := reportObservedAt(report, time.Now())
	for _, fp := range fingerprints {
		var reasons []string
		clean := len(sighted[fp]) == 0
		for _, f := range sighted[fp] {
			r := blockedReasons(report, f)
			if len(r) == 0 {
				clean = true
				break
			}
			reasons = append(reasons, r...)
		}
		if clean {
			kept = append(kept, fp)
			continue
		}
		slices.Sort(reasons)
		at, ok := observed[fp]
		if !ok {
			at = fallback
		}
		blocked = append(blocked, vulnerability.BlockedSighting{Fingerprint: fp, Reasons: slices.Compact(reasons), ObservedAt: at})
	}
	if len(blocked) == 0 {
		return kept
	}
	repo, ok := p.repo.(blockedSightingRepo)
	if !ok {
		return kept
	}
	// The note failing leaves the finding closed all the same; the sighting
	// itself is written with the others.
	if err := repo.NoteSeenBehindBlockPage(ctx, tenantID, reportIDOf(ctx), blocked); err != nil {
		p.logger.Warn("failed to note findings seen only behind a block page", "error", err)
	}
	return kept
}
