package handler

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sourcescope"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// What a connector's source is set to scan
// (docs/architecture/tenable-sc-connector.md, "Configured scope").

// SourceScopeObjectResponse is one object of the source: a scan definition,
// an asset list, a repository or a scan zone.
type SourceScopeObjectResponse struct {
	ID       string `json:"id"`
	Kind     string `json:"kind" enums:"scan,asset_list,repository,scan_zone"`
	SourceID string `json:"source_id"`
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	// Ranges and Names are its entries; a list carries the first ones,
	// range_count and name_count say how many there are.
	Ranges       []string `json:"ranges"`
	Names        []string `json:"names"`
	RangeCount   int      `json:"range_count"`
	NameCount    int      `json:"name_count"`
	Definition   string   `json:"definition,omitempty"`
	AssetListIDs []string `json:"asset_list_ids,omitempty"`
	PolicyID     string   `json:"policy_id,omitempty"`
	RepositoryID string   `json:"repository_id,omitempty"`
	ZoneID       string   `json:"zone_id,omitempty"`
	Schedule     string   `json:"schedule,omitempty"`
	LastRunAt    string   `json:"last_run_at,omitempty"`
	// Incomplete: the API key could not read every entry.
	Incomplete  bool       `json:"incomplete"`
	FirstSeenAt time.Time  `json:"first_seen_at"`
	LastSeenAt  time.Time  `json:"last_seen_at,omitzero"`
	GoneAt      *time.Time `json:"gone_at,omitempty"`
}

// SourceScopeListResponse is one page of a connector's configured scope and
// the state of its last read.
type SourceScopeListResponse struct {
	Data       []SourceScopeObjectResponse `json:"data"`
	Total      int64                       `json:"total"`
	Page       int                         `json:"page"`
	PerPage    int                         `json:"per_page"`
	TotalPages int                         `json:"total_pages"`
	// State is null until the connector reported a scope.
	State *tenablesc.ScopeState `json:"state"`
}

func toSourceScopeObject(o sourcescope.Stored) SourceScopeObjectResponse {
	list := func(in []string) []string {
		if in == nil {
			return []string{}
		}
		return in
	}
	return SourceScopeObjectResponse{ID: o.ID, Kind: o.Kind, SourceID: o.SourceID, Name: o.Name, Type: o.Type,
		Ranges: list(o.Ranges), Names: list(o.Names), RangeCount: o.RangeCount, NameCount: o.NameCount, Definition: o.Definition,
		AssetListIDs: o.AssetListIDs, PolicyID: o.PolicyID, RepositoryID: o.RepositoryID, ZoneID: o.ZoneID, Schedule: o.Schedule,
		LastRunAt: o.LastRunAt, Incomplete: o.Incomplete, FirstSeenAt: o.FirstSeenAt, LastSeenAt: o.LastSeenAt, GoneAt: o.GoneAt}
}

// connectorIDs reads the tenant of the principal and the ids of the path. It
// writes the refusal and returns false when one is not usable.
func (h *IntegrationHandler) connectorIDs(w http.ResponseWriter, r *http.Request) (tenantID, integrationID shared.ID, ok bool) {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.Unauthorized("Invalid tenant").WriteJSON(w)
		return tenantID, integrationID, false
	}
	integrationID, err = shared.IDFromString(r.PathValue("id"))
	if err != nil {
		apierror.BadRequest("Invalid integration ID").WriteJSON(w)
		return tenantID, integrationID, false
	}
	if h.connector == nil {
		apierror.NotFound("Integration").WriteJSON(w)
		return tenantID, integrationID, false
	}
	return tenantID, integrationID, true
}

// ListSourceScope answers GET /api/v1/integrations/{id}/scope-objects.
// @Summary      What a connector's source is set to scan
// @Description  The scan definitions, asset lists, repositories and scan zones a Tenable.sc connector read, with the kinds its API key cannot read. Read only; it authorizes no scan.
// @Tags         Integrations
// @Produce      json
// @Param        id        path   string  true   "Integration ID"  format(uuid)
// @Param        kind      query  string  false  "Kind"  Enums(scan, asset_list, repository, scan_zone)
// @Param        search    query  string  false  "Part of the name"
// @Param        page      query  int     false  "Page"       default(1) minimum(1)
// @Param        per_page  query  int     false  "Page size"  default(20) minimum(1) maximum(100)
// @Success      200  {object}  SourceScopeListResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/{id}/scope-objects [get]
func (h *IntegrationHandler) ListSourceScope(w http.ResponseWriter, r *http.Request) {
	tenantID, integrationID, ok := h.connectorIDs(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	kind := q.Get("kind")
	if kind != "" && !slices.Contains(sourcescope.Kinds, kind) {
		apierror.BadRequest("Unknown kind").WriteJSON(w)
		return
	}
	search := strings.TrimSpace(q.Get("search"))
	if len(search) > 255 {
		apierror.BadRequest("search is too long").WriteJSON(w)
		return
	}
	paging, ok := listPageMax(w, r, 20, 100)
	if !ok {
		return
	}
	items, total, state, err := h.connector.SourceScope(r.Context(), tenantID, integrationID,
		sourcescope.Filter{Kind: kind, Search: search, Limit: paging.Limit(), Offset: paging.Offset()})
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	data := make([]SourceScopeObjectResponse, 0, len(items))
	for _, o := range items {
		data = append(data, toSourceScopeObject(o))
	}
	res := pagination.NewResult(data, int64(total), paging)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(SourceScopeListResponse{Data: res.Data, Total: res.Total, Page: res.Page, PerPage: res.PerPage,
		TotalPages: res.TotalPages, State: state})
}

// GetSourceScopeObject answers GET /api/v1/integrations/{id}/scope-objects/{object_id}.
// @Summary      One object of a connector's configured scope
// @Description  A scan definition, asset list, repository or scan zone with every entry
// @Tags         Integrations
// @Produce      json
// @Param        id         path  string  true  "Integration ID"  format(uuid)
// @Param        object_id  path  string  true  "Object ID"       format(uuid)
// @Success      200  {object}  SourceScopeObjectResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/{id}/scope-objects/{object_id} [get]
func (h *IntegrationHandler) GetSourceScopeObject(w http.ResponseWriter, r *http.Request) {
	tenantID, integrationID, ok := h.connectorIDs(w, r)
	if !ok {
		return
	}
	objectID, err := shared.IDFromString(r.PathValue("object_id"))
	if err != nil {
		apierror.BadRequest("Invalid object ID").WriteJSON(w)
		return
	}
	o, err := h.connector.SourceScopeObject(r.Context(), tenantID, integrationID, objectID)
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(toSourceScopeObject(o))
}
