package handler

// The out-of-scope list (docs/specs/out-of-scope-list.md).

import (
	"encoding/json"
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ExclusionCoverResponse names the exclusion that makes another redundant.
type ExclusionCoverResponse struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
}

// ExclusionOverviewResponse is what the list asks a person to look at.
type ExclusionOverviewResponse struct {
	// EndingSoon: exclusions in effect that end within 30 days.
	EndingSoon int64 `json:"ending_soon"`
	// Covered: exclusions another one in effect makes redundant.
	Covered int `json:"covered"`
}

func (h *ScopeHandler) addExclusionOverview(r *http.Request, out *ScopeExclusionListResponse) error {
	tenantID := middleware.MustGetTenantID(r.Context())
	covered, err := h.service.CoveredExclusions(r.Context(), tenantID)
	if err != nil {
		return err
	}
	o, err := h.service.ExclusionOverview(r.Context(), tenantID, covered)
	if err != nil {
		return err
	}
	out.Overview = &ExclusionOverviewResponse{EndingSoon: o.EndingSoon, Covered: o.Covered}
	for i := range out.Data {
		id, err := shared.IDFromString(out.Data[i].ID)
		if err != nil {
			continue
		}
		if by := covered[id]; by != nil {
			out.Data[i].CoveredBy = &ExclusionCoverResponse{ID: by.ID().String(), Pattern: by.Pattern()}
		}
	}
	return nil
}

// ExclusionAssetsResponse is how many assets one exclusion takes out.
type ExclusionAssetsResponse struct {
	ExclusionID string `json:"exclusion_id"`
	// Assets the exclusion matches among those the caller may see; Sample up
	// to ten of their names.
	Assets int      `json:"assets"`
	Sample []string `json:"sample"`
	// OpenFindings of those assets, and ClosedFindings: closed as out of scope.
	OpenFindings   int `json:"open_findings"`
	ClosedFindings int `json:"closed_findings"`
}

// ExclusionAssetsListResponse lists the counts.
type ExclusionAssetsListResponse struct {
	Data []ExclusionAssetsResponse `json:"data"`
}

// CountExclusionAssets handles GET /api/v1/scope/exclusions/assets
// @Summary      Count the assets exclusions take out of scope
// @Description  For each of up to 100 exclusions of the organization, how many of the caller's visible inventory assets it matches (data scope applies), up to ten of their names, and their findings that are open or closed as out of scope. An exclusion that is not in effect is counted as what it would take out. An unknown id, and an exclusion that names no assets (a path, a finding type, a scanner), is left out. GET /assets?excluded_by= lists the assets of one in effect.
// @Tags         Scope
// @Produce      json
// @Param        ids  query     string  true  "Exclusion ids (comma-separated, at most 100)"
// @Success      200  {object}  ExclusionAssetsListResponse
// @Failure      400  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      503  {object}  apierror.Error  "SCOPE_EXCLUSION_COUNT_TIMEOUT: counting the matching assets ran out of time"
// @Security     BearerAuth
// @Router       /scope/exclusions/assets [get]
func (h *ScopeHandler) CountExclusionAssets(w http.ResponseWriter, r *http.Request) {
	ids := parseQueryArray(r.URL.Query().Get("ids"))
	if len(ids) == 0 {
		apierror.BadRequest("ids is required").WriteJSON(w)
		return
	}
	counts, err := h.service.CountExclusionAssets(r.Context(), middleware.MustGetTenantID(r.Context()), ids)
	if err != nil {
		h.handleServiceError(w, "Scope exclusion", err)
		return
	}
	out := ExclusionAssetsListResponse{Data: make([]ExclusionAssetsResponse, len(counts))}
	for i, c := range counts {
		out.Data[i] = ExclusionAssetsResponse{ExclusionID: c.ExclusionID, Assets: c.Assets, Sample: c.Sample,
			OpenFindings: c.OpenFindings, ClosedFindings: c.ClosedFindings}
		if c.Sample == nil {
			out.Data[i].Sample = []string{}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
