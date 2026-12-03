package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/assettech"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AssetTechnologyHandler serves GET /api/v1/assets/{id}/technologies
// (docs/rfcs/RFC-112-asset-technologies.md): what probes detected on the
// asset, by category.
type AssetTechnologyHandler struct {
	repo      assettech.Repository
	assets    asset.Repository
	dataScope DataScopeEnforcer
	logger    *logger.Logger
}

// NewAssetTechnologyHandler creates the handler.
func NewAssetTechnologyHandler(repo assettech.Repository, assets asset.Repository, log *logger.Logger) *AssetTechnologyHandler {
	return &AssetTechnologyHandler{repo: repo, assets: assets, logger: log}
}

// SetDataScope wires the Layer 2 data scope. Returns h for chaining.
func (h *AssetTechnologyHandler) SetDataScope(e DataScopeEnforcer) *AssetTechnologyHandler {
	h.dataScope = e
	return h
}

// AssetTechnologyResponse is one technology detected on an asset.
type AssetTechnologyResponse struct {
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Category string `json:"category"`
	// Kind: software, infrastructure, http_security or marketing.
	Kind string `json:"kind"`
	// Confidence is the tool's own, 0-100; 0 = the tool gave none.
	Confidence int       `json:"confidence"`
	Source     string    `json:"source,omitempty"`
	FirstSeen  time.Time `json:"first_seen_at"`
	LastSeen   time.Time `json:"last_seen_at"`
	// StillReported is false when no current scan reading shows the
	// technology and only its software (with open or past findings) keeps
	// it: the probe no longer reports it, or a service banner named it.
	StillReported bool `json:"still_reported"`
	// OpenFindings is how many open findings were matched on this
	// technology's software on the asset, as the caller's findings list
	// counts them; omitted without findings:read.
	OpenFindings *int `json:"open_findings,omitempty"`
	// FindingComponentIDs are the software versions those findings were
	// matched on: the findings list filter component_id.
	FindingComponentIDs []string `json:"finding_component_ids,omitempty"`
	// FindingVersions are the versions of FindingComponentIDs, same order.
	FindingVersions []string `json:"finding_versions,omitempty"`
}

// AssetTechnologyListResponse is the list.
type AssetTechnologyListResponse struct {
	Data []AssetTechnologyResponse `json:"data"`
}

// List handles GET /api/v1/assets/{id}/technologies.
// @Summary      List the technologies detected on an asset
// @Description  Every technology a fingerprinting probe detected on the asset (web server, framework or CMS, language, JavaScript library, CDN, hosting, WAF or security service, analytics, security header, other), and every software a service banner or an earlier reading named while it backs findings, with its version when known, the tool's confidence and when it was first and last seen. With findings:read, a technology whose software was matched to vulnerabilities carries the open findings count and the software versions to filter the findings list on (component_id). An asset outside the caller's data scope answers 404.
// @Tags         Assets
// @Produce      json
// @Param        id   path      string  true  "Asset ID"
// @Success      200  {object}  AssetTechnologyListResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /assets/{id}/technologies [get]
func (h *AssetTechnologyHandler) List(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID, err := shared.IDFromString(middleware.GetTenantID(ctx))
	if err != nil || tenantID.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	assetID, err := shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.BadRequest("Invalid asset ID").WriteJSON(w)
		return
	}
	// The asset must be the tenant's and in the caller's data scope; both
	// misses answer the same 404.
	if _, err := h.assets.GetByID(ctx, tenantID, assetID); err != nil || !assetInDataScope(ctx, h.dataScope, tenantID, assetID) {
		apierror.NotFound("Asset").WriteJSON(w)
		return
	}
	techs, err := h.repo.ListByAsset(ctx, tenantID, assetID)
	if err != nil {
		h.logger.Error("asset technologies", "error", err)
		apierror.InternalServerError("Failed to list technologies").WriteJSON(w)
		return
	}
	var findings map[shared.ID]assettech.SoftwareFindings
	if viewer, ok := technologyFindingViewer(ctx); ok {
		list, err := h.repo.OpenSoftwareFindings(ctx, tenantID, assetID, viewer)
		if err != nil {
			h.logger.Error("asset technology findings", "error", err)
			apierror.InternalServerError("Failed to list technologies").WriteJSON(w)
			return
		}
		findings = make(map[shared.ID]assettech.SoftwareFindings, len(list))
		for _, f := range list {
			findings[f.ProductID] = f
		}
	}
	out := AssetTechnologyListResponse{Data: make([]AssetTechnologyResponse, 0, len(techs))}
	for _, t := range techs {
		row := AssetTechnologyResponse{
			Name: t.Name, Version: t.Version, Category: string(t.Category), Kind: string(t.Category.Kind()),
			Confidence: t.Confidence, Source: t.Source, FirstSeen: t.FirstSeen, LastSeen: t.LastSeen,
			StillReported: t.InSet,
		}
		if findings != nil && !t.ProductID.IsZero() {
			f := findings[t.ProductID]
			n := f.Open
			row.OpenFindings = &n
			for i, id := range f.ComponentIDs {
				row.FindingComponentIDs = append(row.FindingComponentIDs, id.String())
				row.FindingVersions = append(row.FindingVersions, f.Versions[i])
			}
		}
		out.Data = append(out.Data, row)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// technologyFindingViewer is the caller as a reader of finding counts: an
// administrator sees every finding; a member needs findings:read and counts
// under the findings list's member visibility rule (a member without a user,
// an API key, gets a user that matches no campaign). ok is false without
// findings:read: the list then carries no finding counts.
func technologyFindingViewer(ctx context.Context) (assettech.FindingViewer, bool) {
	if middleware.IsAdmin(ctx) {
		return assettech.FindingViewer{}, true
	}
	if !middleware.HasPermission(ctx, permission.FindingsRead.String()) {
		return assettech.FindingViewer{}, false
	}
	user := middleware.GetUserID(ctx)
	if _, err := shared.IDFromString(user); err != nil {
		user = shared.ID{}.String()
	}
	return assettech.FindingViewer{MemberUserID: user}, true
}
