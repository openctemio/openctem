package exposurebridge

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/pkg/dberr"
	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var errMatchWithoutAsset = errors.New("the match names no stored asset")

// ProjectTemplateMatches files the info-severity matches of a template
// scanner as info exposures of their assets (exposure.NewTemplateMatchEvent),
// with the same dedupe and reactivate rules as every projection: a match
// seen again bumps its event's last_seen, a resolved one is reactivated, a
// false positive stays closed.
//
// It returns the matches that are not stored, by their position in matches
// in ascending order: no exposure can be built from them, or the store
// refuses them for good. An error is a transient store error
// (dberr.IsTransient) at the first match that met one: the rest was not
// tried, and filing the same matches again creates no second exposure.
func (b *Bridge) ProjectTemplateMatches(ctx context.Context, tenantID shared.ID, matches []exposure.TemplateMatch) ([]exposure.UnstoredMatch, error) {
	var unstored []exposure.UnstoredMatch
	for i := range matches {
		err := b.fileTemplateMatch(ctx, tenantID, &matches[i])
		if err == nil {
			continue
		}
		if dberr.IsTransient(err) {
			return nil, err
		}
		unstored = append(unstored, exposure.UnstoredMatch{Index: i, Err: err})
	}
	return unstored, nil
}

func (b *Bridge) fileTemplateMatch(ctx context.Context, tenantID shared.ID, m *exposure.TemplateMatch) error {
	if m.AssetID.IsZero() {
		return errMatchWithoutAsset
	}
	ev, err := exposure.NewTemplateMatchEvent(tenantID, *m)
	if err != nil {
		return err
	}
	return upsertExposureEvent(ctx, b.exposureRepo, b.historyRepo, b.logger, ev, "template scan")
}
