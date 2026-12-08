package handler

import (
	"context"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/keyinventory"
)

// AdminKeysHandler serves Console > Settings > Keys and trust: the
// installation's keys, certificates and signature roots, what each is for,
// where it comes from, its public identifier and its expiry. Read-only; no
// key material, secret value or file path is ever in the answer.
type AdminKeysHandler struct {
	build func(ctx context.Context) keyinventory.Inventory
}

// NewAdminKeysHandler creates the handler over an inventory source.
func NewAdminKeysHandler(build func(ctx context.Context) keyinventory.Inventory) *AdminKeysHandler {
	return &AdminKeysHandler{build: build}
}

// List handles GET /api/v1/admin/keys.
//
// @Summary      Keys and trust (platform admin)
// @Description  The installation's keys, certificates and signature roots: purpose, kind, algorithm, public key ids or fingerprints, source (generated, environment, console, derived from the encryption key), creation and expiry when known, status (healthy, expires_soon, expired, unknown), whether it must never be rotated, and how many sensors follow it. Read-only, any admin role holding platform.settings.read; never returns key material or secret values.
// @Tags         Admin
// @Produce      json
// @Success      200  {object}  keyinventory.Inventory
// @Router       /admin/keys [get]
func (h *AdminKeysHandler) List(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, h.build(ctx))
}
