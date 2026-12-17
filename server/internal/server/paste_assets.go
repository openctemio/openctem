package server

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/asset"
	easmapp "github.com/openctemio/openctem/server/internal/app/easm"
	"github.com/openctemio/openctem/server/internal/app/ingest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// newPasteAssets wires the creation of the missing assets of a pasted group
// list: the asset service creates them, the active gate says which names the
// organization's scope covers, and the scan stamper records the others,
// discovered or held as candidates per the organization's "Review discovered
// assets first" switch (settings).
func newPasteAssets(assets *asset.AssetService, gate *easmapp.ActiveGate, holder ingest.ImportCandidateHolder, settings easmapp.ScopeJoinSettings) asset.PasteAssets {
	return asset.PasteAssets{
		Create: assets.CreateAsset,
		Covered: func(ctx context.Context, tenantID shared.ID, names []string) (map[string]bool, error) {
			via, err := gate.CoverOf(ctx, tenantID, names)
			if err != nil {
				return nil, err
			}
			out := make(map[string]bool, len(via))
			for n := range via {
				out[n] = true
			}
			return out, nil
		},
		HoldCandidates: func(ctx context.Context, tenantID shared.ID, created []asset.CreatedPasteAsset) (bool, error) {
			scanned := make([]ingest.ScannedAsset, len(created))
			for i, c := range created {
				scanned[i] = ingest.ScannedAsset{ID: c.ID, Name: c.Name, Type: c.Type, Created: true}
			}
			held := easmapp.ReviewBeforeInventory(ctx, settings, tenantID)
			return held, holder.HoldImportCandidates(ctx, tenantID, scanned)
		},
	}
}
