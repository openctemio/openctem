package handler

import (
	"net/http"

	selectionapp "github.com/openctemio/openctem/server/internal/app/assetselection"
)

// SetSelections wires the preview of rules that choose assets.
func (h *AssetHandler) SetSelections(s *selectionapp.Service) { h.selections = s }

// PreviewSelection handles POST /api/v1/assets/selection/preview
func (h *AssetHandler) PreviewSelection(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNotImplemented)
}
