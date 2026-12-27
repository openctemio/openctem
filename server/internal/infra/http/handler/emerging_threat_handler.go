package handler

// Emerging-threat alerts (docs/rfcs/RFC-117-emerging-threat-alerts.md §4).
// The organization comes from the token; every read and write is narrowed
// to the caller's data scope: an alert with no asset in scope answers 404,
// and its counts, assets and findings are those in scope. Marking an alert
// not affected needs every asset of it in scope (409 otherwise).

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/audit"
	threatalertapp "github.com/openctemio/openctem/server/internal/app/threatalert"
	"github.com/openctemio/openctem/server/internal/app/threatresponse"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/advisory"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/threatalert"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// stateFilterOpen is the state filter for new, acknowledged and remediating.
const stateFilterOpen = "open"

// EmergingThreatHandler serves /api/v1/emerging-threats.
type EmergingThreatHandler struct {
	service   *threatalertapp.Service
	response  *threatresponse.Service
	dataScope DataScopeEnforcer
	logger    *logger.Logger
}

// NewEmergingThreatHandler creates the handler. A nil data scope enforcer
// is refused at request time (fail closed).
func NewEmergingThreatHandler(svc *threatalertapp.Service, scope DataScopeEnforcer, log *logger.Logger) *EmergingThreatHandler {
	return &EmergingThreatHandler{service: svc, dataScope: scope, logger: log}
}

// EmergingThreatSummary is one alert in the list.
type EmergingThreatSummary struct {
	ID            string   `json:"id"`
	VulnID        string   `json:"vuln_id"`
	Title         string   `json:"title"`
	Severity      string   `json:"severity"`
	Level         string   `json:"level" enums:"immediate,digest,listed"`
	Tier          string   `json:"tier" enums:"confirmed,possible"`
	State         string   `json:"state" enums:"new,acknowledged,remediating,not_affected,resolved"`
	ETS           int      `json:"ets"`
	InKEV         bool     `json:"in_kev"`
	KEVRansomware bool     `json:"kev_ransomware"`
	EPSS          *float64 `json:"epss"`
	// ConfirmedHosts, LikelyHosts and PossibleHosts count the affected hosts
	// of each tier in the caller's scope, the rows of asset_groups: a host
	// that serves several ports is one. InternetFacingHosts counts the hosts
	// with an internet-facing service.
	ConfirmedHosts      int `json:"confirmed_hosts"`
	LikelyHosts         int `json:"likely_hosts"`
	PossibleHosts       int `json:"possible_hosts"`
	InternetFacingHosts int `json:"internet_facing_hosts"`
	// CriticalHosts counts the affected hosts of criticality "critical";
	// Product names the best match and ProductCount the distinct matching
	// products, all over the caller's scope.
	CriticalHosts int    `json:"critical_hosts"`
	Product       string `json:"product"`
	ProductCount  int    `json:"product_count"`
	// ETSBreakdown is the parts of ets, null when the stored parts do not
	// add up to ets: the API never sends parts that contradict the score.
	ETSBreakdown  *threatalert.Breakdown `json:"ets_breakdown"`
	LastEventKind string                 `json:"last_event_kind"`
	EventAt       *time.Time             `json:"event_at"`
	SourceAt      *time.Time             `json:"source_at"`
	// CreatedAt is when the threat was first found to touch the
	// organization. ClosedAt and StateReason say when and why a closed alert
	// closed (null and empty while it is open).
	CreatedAt   time.Time  `json:"created_at"`
	ClosedAt    *time.Time `json:"closed_at"`
	StateReason string     `json:"state_reason"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// EmergingThreatListResponse is a page of alerts and the viewer's counts.
type EmergingThreatListResponse struct {
	ListResponse[EmergingThreatSummary]
	Summary threatalert.Summary `json:"summary"`
}

// EmergingThreatAsset is one affected asset in scope.
type EmergingThreatAsset struct {
	AssetID        string `json:"asset_id"`
	AssetName      string `json:"asset_name"`
	AssetType      string `json:"asset_type"`
	Tier           string `json:"tier" enums:"confirmed,likely,possible"`
	Confidence     int    `json:"confidence"`
	InternetFacing bool   `json:"internet_facing"`
	Criticality    string `json:"criticality"`
	Product        string `json:"product"`
	VersionSeen    string `json:"version_seen"`
	FindingID      string `json:"finding_id"`
	FindingStatus  string `json:"finding_status"`
	TaskID         string `json:"task_id"`
}

// EmergingThreatHostService is one affected asset of a host row.
type EmergingThreatHostService struct {
	EmergingThreatAsset
	// Label names the service within its host: the scheme, an explicit
	// non-default port and the path ("http", "https:8443"). Empty for an asset
	// that is not named by a URL.
	Label string `json:"label"`
}

// EmergingThreatHost is the affected assets of one host in one tier. Assets
// named by a URL of the same host share a row; any other asset is a row of
// its own.
type EmergingThreatHost struct {
	// Host is the row's title: the host of the services, or the asset's name.
	Host string `json:"host"`
	// AssetID is set when the row is one asset that is not named by a URL.
	AssetID string `json:"asset_id"`
	// InternetFacing: any of the services is.
	InternetFacing bool `json:"internet_facing"`
	// Criticality is the highest of the services.
	Criticality string   `json:"criticality"`
	Products    []string `json:"products"`
	Versions    []string `json:"versions"`
	// Services lists every asset of the row with its own finding and task.
	Services []EmergingThreatHostService `json:"services"`
}

// EmergingThreatAssetGroup is the host rows of one tier.
type EmergingThreatAssetGroup struct {
	Tier  string               `json:"tier" enums:"confirmed,likely,possible"`
	Hosts []EmergingThreatHost `json:"hosts"`
}

// EmergingThreatEvent is one public event of the vulnerability.
type EmergingThreatEvent struct {
	Kind     string         `json:"kind"`
	At       time.Time      `json:"at"`
	SourceAt *time.Time     `json:"source_at"`
	Detail   map[string]any `json:"detail"`
}

// EmergingThreatDetail is one alert as the viewer sees it.
type EmergingThreatDetail struct {
	EmergingThreatSummary
	RecommendedAction string `json:"recommended_action" enums:"patch_now,confirm,patch_within_sla,no_action,not_affected"`
	// Rejected: the source withdrew this CVE. Its alerts are closed with the
	// reason rejected_upstream; one still open (a race, or a row older than the
	// rule) reads as "no action" until the next planner pass closes it.
	Rejected        bool                  `json:"rejected"`
	Description     string                `json:"description"`
	CVSSScore       *float64              `json:"cvss_score"`
	PublishedAt     *time.Time            `json:"published_at"`
	KEVDateAdded    string                `json:"kev_date_added"`
	StateNote       string                `json:"state_note"`
	StateChangedAt  *time.Time            `json:"state_changed_at"`
	SuppressedUntil *time.Time            `json:"suppressed_until"`
	CanSuppress     bool                  `json:"can_suppress"`
	Assets          []EmergingThreatAsset `json:"assets"`
	// AssetGroups is the same assets as one row per host, by tier (confirmed,
	// likely, possible; a tier without an asset is left out).
	AssetGroups []EmergingThreatAssetGroup `json:"asset_groups"`
	Timeline    []EmergingThreatEvent      `json:"timeline"`
	// Exploitation is the strongest status a reviewed advisory card states
	// (none, poc_public, weaponised, exploited_itw,
	// vendor_confirmed_exploited) and ExploitationSources the public sources
	// it cites.
	Exploitation        string   `json:"exploitation" enums:"none,poc_public,weaponised,exploited_itw,vendor_confirmed_exploited"`
	ExploitationSources []string `json:"exploitation_sources"`
	// Card is the advisory card when the alert is keyed by one (vuln_id is
	// then the card id, OCA-YYYY-NNNN). Its text is plain text: render it
	// as text, never as markup; its links are https and point to public
	// write-ups (never to be opened by a tool).
	Card *advisory.Card `json:"card,omitempty"`
}

// EmergingThreatStateRequest is a triage decision.
type EmergingThreatStateRequest struct {
	State  string `json:"state" enums:"new,acknowledged,remediating,not_affected"`
	Reason string `json:"reason" enums:"version_not_affected,feature_not_used,compensating_control,wrong_product,asset_decommissioned"`
	Note   string `json:"note"`
}

func toEmergingSummary(a *threatalert.Alert) EmergingThreatSummary {
	var parts *threatalert.Breakdown
	if b, ok := a.ScoreParts(); ok {
		parts = &b
	}
	return EmergingThreatSummary{ID: a.ID.String(), VulnID: a.VulnID, Title: a.Title, Severity: a.Severity,
		Level: string(a.Level), Tier: string(a.Tier), State: string(a.State), ETS: a.ETS, InKEV: a.InKEV,
		KEVRansomware: a.KEVRansomware, EPSS: a.EPSS, ConfirmedHosts: a.Confirmed, LikelyHosts: a.Likely,
		PossibleHosts: a.Possible, InternetFacingHosts: a.InternetFacing, CriticalHosts: a.Critical, Product: a.Product, ProductCount: a.ProductCount,
		ETSBreakdown: parts, LastEventKind: a.LastEventKind, EventAt: a.EventAt, SourceAt: a.SourceAt,
		CreatedAt: a.CreatedAt, ClosedAt: a.ClosedAt(), StateReason: a.StateReason, UpdatedAt: a.UpdatedAt}
}

func toEmergingDetail(d *threatalert.Detail) EmergingThreatDetail {
	out := EmergingThreatDetail{EmergingThreatSummary: toEmergingSummary(&d.Alert), Rejected: d.Vuln.Rejected,
		RecommendedAction: threatalert.ActionFor(&d.Alert, d.Vuln),
		Description:       threatalert.PlainText(d.Vuln.Description, 1000), CVSSScore: d.Vuln.CVSSScore,
		PublishedAt: d.Vuln.Published, StateNote: d.Alert.StateNote,
		StateChangedAt: d.Alert.StateChangedAt, SuppressedUntil: d.Alert.SuppressedUntil, CanSuppress: d.AllInScope,
		Assets: make([]EmergingThreatAsset, 0, len(d.Assets)), Timeline: make([]EmergingThreatEvent, 0, len(d.Timeline)),
		Exploitation: string(advisory.Stronger(advisory.ExploitNone, d.Vuln.Exploitation)), ExploitationSources: d.Vuln.ExploitationSources,
		Card: d.Card}
	if out.ExploitationSources == nil {
		out.ExploitationSources = []string{}
	}
	if d.Vuln.KEVDateAdded != nil {
		out.KEVDateAdded = d.Vuln.KEVDateAdded.Format(time.DateOnly)
	}
	for _, a := range d.Assets {
		out.Assets = append(out.Assets, toEmergingAsset(a))
	}
	out.AssetGroups = toEmergingAssetGroups(threatalert.GroupByHost(d.Assets))
	for _, e := range d.Timeline {
		det := e.Detail
		if det == nil {
			det = map[string]any{}
		}
		out.Timeline = append(out.Timeline, EmergingThreatEvent{Kind: e.Kind, At: e.At, SourceAt: e.SourceAt, Detail: det})
	}
	return out
}

func toEmergingAsset(a threatalert.AssetView) EmergingThreatAsset {
	v := EmergingThreatAsset{AssetID: a.AssetID.String(), AssetName: a.Name, AssetType: a.Type, Tier: string(a.Kind),
		Confidence: a.Confidence, InternetFacing: a.InternetFacing, Criticality: a.Criticality, Product: a.Product,
		VersionSeen: a.Version, FindingStatus: a.FindingStatus}
	if a.FindingID != nil {
		v.FindingID = a.FindingID.String()
	}
	if a.TaskID != nil {
		v.TaskID = a.TaskID.String()
	}
	return v
}

func toEmergingAssetGroups(groups []threatalert.HostGroup) []EmergingThreatAssetGroup {
	out := make([]EmergingThreatAssetGroup, 0, len(groups))
	for _, g := range groups {
		eg := EmergingThreatAssetGroup{Tier: string(g.Kind), Hosts: make([]EmergingThreatHost, 0, len(g.Hosts))}
		for _, h := range g.Hosts {
			eh := EmergingThreatHost{Host: h.Host, InternetFacing: h.InternetFacing, Criticality: h.Criticality,
				Products: append([]string{}, h.Products...), Versions: append([]string{}, h.Versions...),
				Services: make([]EmergingThreatHostService, 0, len(h.Services))}
			if h.AssetID != nil {
				eh.AssetID = h.AssetID.String()
			}
			for _, s := range h.Services {
				eh.Services = append(eh.Services,
					EmergingThreatHostService{EmergingThreatAsset: toEmergingAsset(s.AssetView), Label: s.Label})
			}
			eg.Hosts = append(eg.Hosts, eh)
		}
		out = append(out, eg)
	}
	return out
}

func (h *EmergingThreatHandler) scope(w http.ResponseWriter, r *http.Request) (shared.ID, *shared.DataScope, bool) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tid.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return shared.ID{}, nil, false
	}
	if h.service == nil || h.dataScope == nil {
		apierror.NotFound("Emerging threats").WriteJSON(w)
		return shared.ID{}, nil, false
	}
	scope, err := h.dataScope.Resolve(r.Context(), tid)
	if err != nil {
		h.logger.Warn("emerging threats: resolve data scope", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Failed to resolve data scope").WriteJSON(w)
		return shared.ID{}, nil, false
	}
	return tid, scope, true
}

func (h *EmergingThreatHandler) writeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(err.Error()).WriteJSON(w)
	case errors.Is(err, threatalert.ErrOutOfScope):
		apierror.Conflict("The alert has assets outside your data scope: it cannot be marked not affected").WriteJSON(w)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Emerging threat").WriteJSON(w)
	default:
		h.logger.Error("emerging threats", "error", logger.SanitizeError(err))
		apierror.InternalServerError("Emerging threats failed").WriteJSON(w)
	}
}

// emergingFilter reads the filters of the list; problem says what is wrong
// with them. The page and list_threats read them here.
func emergingFilter(q url.Values) (f threatalert.ListFilter, problem string) {
	f = threatalert.ListFilter{View: threatalert.View(q.Get("view")), Level: threatalert.Level(q.Get("level")), Tier: threatalert.Tier(q.Get("tier")),
		InternetOnly: q.Get("exposure") == "internet", KEVOnly: q.Get("kev") == queryParamTrue, Search: truncateQuery(q.Get("search"), 100)}
	switch {
	case f.Level != "" && !f.Level.IsValid():
		return f, "level must be immediate, digest or listed"
	case f.Tier != "" && !f.Tier.IsValid():
		return f, "tier must be confirmed or possible"
	case f.View != "" && !f.View.IsValid():
		return f, "view must be affected, unsure or closed"
	}
	switch st := q.Get("state"); {
	case f.View != "" && (st == "" || (st == stateFilterOpen && f.View != threatalert.ViewClosed)):
		// The view names its states.
	case f.View != "" && !f.View.Holds(threatalert.State(st)):
		return f, "the view " + string(f.View) + " has no alert in that state"
	case st == "" || st == stateFilterOpen:
		f.States = []threatalert.State{threatalert.StateNew, threatalert.StateAcknowledged, threatalert.StateRemediating}
	case st == sectionAll:
	case !threatalert.State(st).IsValid():
		return f, "state must be open, all, new, acknowledged, remediating, not_affected or resolved"
	default:
		f.States = []threatalert.State{threatalert.State(st)}
	}
	return f, ""
}

// List handles GET /api/v1/emerging-threats.
// @Summary      List emerging-threat alerts
// @Description  One alert per vulnerability that newly affects the organization (new CVE, KEV addition, EPSS jump), with the Emerging Threat Score and the level that decided delivery. Only alerts with at least one asset in the caller's data scope; the counts are hosts in scope (confirmed_hosts, likely_hosts, possible_hosts: a host that serves several ports is one). state=open (default) is new, acknowledged and remediating; state=all lists every state. view picks one tab instead; a state outside it answers 400. For a caller with a limited data scope the level, score, tier and product are those the hosts in scope give. The summary counts the three views (affected, unsure, closed) and, within the open view asked for, the levels and the other figures.
// @Tags         Emerging threats
// @Produce      json
// @Security     BearerAuth
// @Param        view      query string false "affected (open, a confirmed or likely host in scope), unsure (open, only hosts of unknown version) or closed; every alert is in exactly one"
// @Param        level     query string false "immediate, digest or listed"
// @Param        state     query string false "open (default), all, new, acknowledged, remediating, not_affected or resolved"
// @Param        tier      query string false "confirmed or possible"
// @Param        exposure  query string false "internet: only alerts with an internet-facing asset"
// @Param        kev       query bool false "true: only alerts whose vulnerability is known exploited (KEV)"
// @Param        search    query string false "Vulnerability id or title"
// @Param        page      query int false "Page (default 1)"
// @Param        per_page  query int false "Per page (default 25, max 100)"
// @Success      200  {object}  EmergingThreatListResponse
// @Failure      400  {object}  apierror.Error
// @Router       /emerging-threats [get]
func (h *EmergingThreatHandler) List(w http.ResponseWriter, r *http.Request) {
	tid, scope, ok := h.scope(w, r)
	if !ok {
		return
	}
	f, problem := emergingFilter(r.URL.Query())
	if problem != "" {
		apierror.BadRequest(problem).WriteJSON(w)
		return
	}
	paging, ok := listPageMax(w, r, 25, 100)
	if !ok {
		return
	}
	f.Page, f.PerPage = paging.Page, paging.PerPage
	items, total, sum, err := h.service.List(r.Context(), tid, scope, f)
	if err != nil {
		h.writeErr(w, err)
		return
	}
	data := make([]EmergingThreatSummary, 0, len(items))
	for i := range items {
		data = append(data, toEmergingSummary(&items[i]))
	}
	pages := (total + f.PerPage - 1) / f.PerPage
	writeJSON(w, http.StatusOK, EmergingThreatListResponse{ListResponse: ListResponse[EmergingThreatSummary]{Data: data,
		Total: int64(total), Page: f.Page, PerPage: f.PerPage, TotalPages: pages,
		Links: NewPaginationLinks(r, f.Page, f.PerPage, pages)}, Summary: sum})
}

// Get handles GET /api/v1/emerging-threats/{id}.
// @Summary      Get an emerging-threat alert
// @Description  The alert with its score breakdown, what changed (public events), exploitation facts and the affected assets in the caller's data scope (confirmed, likely, possibly affected) with their findings and remediation tasks. can_suppress says whether every asset of the alert is in scope. 404 when no asset of the alert is in scope.
// @Tags         Emerging threats
// @Produce      json
// @Security     BearerAuth
// @Param        id   path string true "Alert ID"
// @Success      200  {object}  EmergingThreatDetail
// @Failure      404  {object}  apierror.Error
// @Router       /emerging-threats/{id} [get]
func (h *EmergingThreatHandler) Get(w http.ResponseWriter, r *http.Request) {
	tid, scope, ok := h.scope(w, r)
	if !ok {
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Emerging threat").WriteJSON(w)
		return
	}
	d, err := h.service.Get(r.Context(), tid, scope, id)
	if err != nil {
		h.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toEmergingDetail(d))
}

// SetState handles POST /api/v1/emerging-threats/{id}/state.
// @Summary      Triage an emerging-threat alert
// @Description  Sets the alert's state: new (reopen), acknowledged, remediating or not_affected. not_affected needs a reason (version_not_affected, feature_not_used, compensating_control, wrong_product, asset_decommissioned) and every asset of the alert in the caller's data scope; it suppresses the alert for 180 days unless a stronger match or a KEV addition reopens it. Audited.
// @Tags         Emerging threats
// @Accept       json
// @Produce      json
// @Security     BearerAuth
// @Param        id    path string true "Alert ID"
// @Param        body  body EmergingThreatStateRequest true "Decision"
// @Success      200  {object}  EmergingThreatDetail
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /emerging-threats/{id}/state [post]
func (h *EmergingThreatHandler) SetState(w http.ResponseWriter, r *http.Request) {
	tid, scope, ok := h.scope(w, r)
	if !ok {
		return
	}
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Emerging threat").WriteJSON(w)
		return
	}
	actor, err := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err != nil {
		apierror.Unauthorized("Authentication required").WriteJSON(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req EmergingThreatStateRequest
	if err := dec.Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	d, err := h.service.ChangeState(r.Context(), tid, scope, id, threatalertapp.StateChange{
		State: threatalert.State(req.State), Reason: req.Reason, Note: strings.TrimSpace(req.Note), Actor: actor,
	}, audit.AuditContext{
		TenantID: tid.String(), ActorID: actor.String(), ActorEmail: auditActorEmail(r.Context()),
		ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(r.Context()),
	})
	if err != nil {
		h.writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toEmergingDetail(d))
}
