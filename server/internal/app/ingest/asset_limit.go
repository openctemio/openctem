package ingest

// The organization's asset limit (docs/architecture/limits.md): a report's
// known assets are always updated, its new ones are stored in report order up
// to the room left, and the platform's own additions (parent domains, resolved
// addresses) come after them. What the limit refused is counted on the output,
// so such a report never counts as complete.

import (
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// overAssetLimit separates the refusal of part of an UpsertBatch from an
// error that stored nothing.
func overAssetLimit(err error) (*asset.OverLimitError, error) {
	var over *asset.OverLimitError
	if errors.As(err, &over) {
		return over, nil
	}
	return nil, err
}

// noteOverLimit records the report assets the limit refused and forgets them,
// so nothing is linked to a row that does not exist.
func noteOverLimit(over *asset.OverLimitError, newAssets []*asset.Asset, assetMap map[string]shared.ID,
	existingMap map[string]*asset.Asset, output *Output) {
	if over == nil {
		return
	}
	ids := map[shared.ID]bool{}
	for _, a := range newAssets {
		if !over.Names[a.Name()] {
			continue
		}
		ids[a.ID()] = true
		if existingMap[a.Name()] == a {
			delete(existingMap, a.Name())
		}
	}
	if output.OverLimitAssetRefs == nil {
		output.OverLimitAssetRefs = map[string]bool{}
	}
	for ref, id := range assetMap {
		if ids[id] {
			delete(assetMap, ref)
			output.OverLimitAssetRefs[ref] = true
			output.AssetsOverLimit++
		}
	}
	addError(output, fmt.Sprintf("%d new assets not added: the organization's asset limit is reached", output.AssetsOverLimit))
}

// noteDerivedOverLimit is noteOverLimit for assets the platform derived.
func noteDerivedOverLimit(over *asset.OverLimitError, existingMap map[string]*asset.Asset, output *Output) {
	if over == nil {
		return
	}
	for name := range over.Names {
		delete(existingMap, name)
	}
	output.DerivedOverLimit += len(over.Names)
}
