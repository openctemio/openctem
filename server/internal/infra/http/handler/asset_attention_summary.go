package handler

import (
	"context"
	"errors"
	"net/http"

	assetapp "github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// AttentionSuggestionCounter counts the caller's pending relationship
// suggestions (*asset.RelationshipSuggestionService, data scope applied).
type AttentionSuggestionCounter interface {
	CountPending(ctx context.Context, tenantID string) (int64, error)
}

// AttentionDedupCounter counts the caller's pending duplicate reviews
// (*AdminDedupHandler), capped where the review list stops.
type AttentionDedupCounter interface {
	CountPendingReviews(ctx context.Context, tenantID string) (int64, bool, error)
}

// AttentionModuleReader says whether a module's data may be read for the
// tenant (*middleware.ModuleGate).
type AttentionModuleReader interface {
	IsReadable(ctx context.Context, tenantID, moduleID string) bool
}

// AttentionScopeReader says whether the caller's organization has declared a
// scope entry they may see (*ScopeHandler).
type AttentionScopeReader interface {
	ScopeDeclared(r *http.Request) (bool, error)
}

// SetAttentionScope wires the summary's scope_declared.
func (h *AssetHandler) SetAttentionScope(s AttentionScopeReader) { h.attentionScope = s }

// SetAttentionSources wires the two reasons that are not asset filters:
// relationship suggestions and duplicate reviews. A nil source leaves its
// reason out of the summary.
func (h *AssetHandler) SetAttentionSources(s AttentionSuggestionCounter, d AttentionDedupCounter, m AttentionModuleReader) {
	h.attentionSuggestions, h.attentionDedup, h.attentionModules = s, d, m
}

// AttentionCountResponse is one reason's figure.
type AttentionCountResponse struct {
	// Count is how many items wait; it stops at Cap when Capped.
	Count int64 `json:"count"`
	// Capped: more than Count are waiting (the list's own total stops there too).
	Capped bool `json:"capped,omitempty"`
}

// AttentionSummaryResponse is what Needs attention counts, per reason.
type AttentionSummaryResponse struct {
	ValidatePrimary  AttentionCountResponse `json:"validate_primary"`
	DecideMonitoring AttentionCountResponse `json:"decide_monitoring"`
	Unscanned        AttentionCountResponse `json:"unscanned"`
	NoOwner          AttentionCountResponse `json:"no_owner"`
	Context          AttentionCountResponse `json:"context"`
	// MissingDetails: assets without a field their type recommends
	// (inventory health, refreshed by the health reconciler).
	MissingDetails AttentionCountResponse `json:"missing_details"`
	// MissingLink: assets without a link their type expects.
	MissingLink AttentionCountResponse `json:"missing_link"`
	// OwnerNotConfirmed: assets whose owners were asked to confirm them and
	// have not, or said the asset is not theirs.
	OwnerNotConfirmed AttentionCountResponse `json:"owner_not_confirmed"`
	// NotSeenLately: assets the lifecycle worker marked stale (the
	// inventory health figure; the inventory list filtered by status, not
	// a queue reason).
	NotSeenLately AttentionCountResponse `json:"not_seen_lately"`
	// Assets is every asset the caller can see: at 0, a reason at 0 means
	// there is nothing to check yet, not that the work is done.
	Assets AttentionCountResponse `json:"assets"`
	// Relationships is left out when the relationships module is off.
	Relationships *AttentionCountResponse `json:"relationships,omitempty"`
	// Duplicates is the pending duplicate reviews the review page lists.
	Duplicates *AttentionCountResponse `json:"duplicates,omitempty"`
	// ScopeDeclared: the organization has a scope entry (the asset list
	// shows its Scope column then). Only for callers who may read scope, with
	// the scope module on; left out otherwise.
	ScopeDeclared *bool `json:"scope_declared,omitempty"`
}

// AttentionSummary handles GET /api/v1/assets/attention/summary
// @Summary      Needs attention counts
// @Description  How many items wait under each Needs attention reason, in one request: validate primary, decide monitoring, not scanned in 30 days, no owner, criticality not set, missing details, missing link, owner not confirmed, relationships to review and possible duplicates, plus the not-seen-lately figure (stale assets) and, for callers who may read scope, scope_declared (the organization has a scope entry). Each asset figure is the total GET /assets returns for the same reason's filter (the same filter, the caller's data scope, exact up to 10,000 then capped); relationships and duplicates are counted over the caller's data scope too. Relationships is left out when the relationships module is off. Same permission as the asset list.
// @Tags         Assets
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AttentionSummaryResponse
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      503  {object}  apierror.Error
// @Router       /assets/attention/summary [get]
func (h *AssetHandler) AttentionSummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	caller := assetapp.ListCaller{TenantID: tenantID, UserID: middleware.GetUserID(ctx),
		IsAdmin: middleware.IsAdmin(ctx), APIKey: middleware.ReadsOnOwnScope(ctx)}
	counts, err := h.service.AttentionAssetCounts(ctx, caller, h.unclassifiedScanned(r, tenantID))
	if err != nil {
		if errors.Is(err, asset.ErrQueryTimeout) {
			apierror.QueryTimeout("The assets query took too long").WriteJSON(w)
			return
		}
		h.handleServiceError(w, err)
		return
	}
	one := func(id string) AttentionCountResponse {
		return AttentionCountResponse{Count: counts[id].Count, Capped: counts[id].Capped}
	}
	out := AttentionSummaryResponse{
		ValidatePrimary: one("validate_primary"), DecideMonitoring: one("decide_monitoring"),
		Unscanned: one("unscanned"), NoOwner: one("no_owner"), Context: one("context"),
		MissingDetails: one("missing_details"), MissingLink: one("missing_link"),
		OwnerNotConfirmed: one("owner_not_confirmed"),
		NotSeenLately:     one(assetapp.NotSeenLatelyID),
		Assets:            one(assetapp.AllAssetsID),
	}
	if h.attentionSuggestions != nil && (h.attentionModules == nil || h.attentionModules.IsReadable(ctx, tenantID, moduledom.ModuleRelationships)) {
		n, err := h.attentionSuggestions.CountPending(ctx, tenantID)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		out.Relationships = &AttentionCountResponse{Count: n}
	}
	if h.attentionDedup != nil {
		n, capped, err := h.attentionDedup.CountPendingReviews(ctx, tenantID)
		if err != nil {
			h.handleServiceError(w, err)
			return
		}
		out.Duplicates = &AttentionCountResponse{Count: n, Capped: capped}
	}
	out.ScopeDeclared = h.scopeDeclared(r, tenantID)
	writeJSON(w, http.StatusOK, out)
}

// scopeDeclared answers under the gates of GET /scope/targets; nil when the
// caller may not know, and on an error (the page then shows the column).
func (h *AssetHandler) scopeDeclared(r *http.Request, tenantID string) *bool {
	ctx := r.Context()
	if h.attentionScope == nil || !middleware.HasPermission(ctx, permission.ScopeRead.String()) ||
		(h.attentionModules != nil && !h.attentionModules.IsReadable(ctx, tenantID, moduledom.ModuleScopeConfig)) {
		return nil
	}
	declared, err := h.attentionScope.ScopeDeclared(r)
	if err != nil {
		h.logger.Warn("attention summary: failed to read the scope", "error", err)
		return nil
	}
	return &declared
}
