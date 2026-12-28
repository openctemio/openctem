package handler

// When an asset was last scanned, on asset responses
// (docs/architecture/asset-last-scan.md): a risk score of 0 is good news only
// for an asset somebody looked at. Read in one tenant-scoped query per
// response, for assets the caller already passed the data scope for.

import (
	"context"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// AssetLastScanReader reads when a tenant's assets were last scanned
// (*postgres.AssetLastScanRepository).
type AssetLastScanReader interface {
	LastScans(ctx context.Context, tenantID shared.ID, ids []shared.ID) (map[shared.ID]*time.Time, error)
}

// AssetLastScan says when an asset was last scanned.
type AssetLastScan struct {
	// At is null when no scan reached the asset yet.
	At *time.Time `json:"at" extensions:"x-nullable"`
}

// SetLastScans wires the reader.
func (h *AssetHandler) SetLastScans(r AssetLastScanReader) { h.lastScans = r }

// SetLastScans wires the reader of a group's asset list.
func (h *AssetGroupHandler) SetLastScans(r AssetLastScanReader) *AssetGroupHandler {
	h.lastScans = r
	return h
}

// readLastScans is the last scan of each asset; nil (the field is left out:
// not known) when it could not be read.
func readLastScans(ctx context.Context, r AssetLastScanReader, tenantID string, rawIDs []string, warn func(msg string, args ...any)) map[string]*AssetLastScan {
	if r == nil || len(rawIDs) == 0 {
		return nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil
	}
	ids := make([]shared.ID, 0, len(rawIDs))
	for _, raw := range rawIDs {
		if id, err := shared.IDFromString(raw); err == nil {
			ids = append(ids, id)
		}
	}
	scans, err := r.LastScans(ctx, tid, ids)
	if err != nil {
		warn("last scan of assets not read", "error", err)
		return nil
	}
	out := make(map[string]*AssetLastScan, len(scans))
	for id, at := range scans {
		out[id.String()] = &AssetLastScan{At: at}
	}
	return out
}

func (h *AssetHandler) addLastScans(r *http.Request, tenantID string, out []*AssetResponse) {
	ids := make([]string, len(out))
	for i, a := range out {
		ids[i] = a.ID
	}
	scans := readLastScans(r.Context(), h.lastScans, tenantID, ids, h.logger.Warn)
	for _, a := range out {
		a.LastScan = scans[a.ID]
	}
}
