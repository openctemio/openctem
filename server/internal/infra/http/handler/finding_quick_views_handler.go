package handler

// Quick-view counts of the findings list (research 234 D1).

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// FindingQuickViewResponse is one quick view with the caller's count.
type FindingQuickViewResponse struct {
	// Key: active, needs_triage, my_queue, sla_breached, pending_approval,
	// accepted_expiring, closed, my_team, my_due_soon, my_accepted_expiring,
	// actionable (open P0 and P1), known_exploited (open, on the known
	// exploited list), waiting_check, waiting_fix or being_retested (open, by
	// whose turn it is).
	Key string `json:"key"`
	// Count is the total GET /findings?<params> returns to the same caller.
	// Absent (never 0) when counting ran out of time.
	Count *int64 `json:"count,omitempty"`
	// Params is the GET /findings query string that lists the view.
	Params string `json:"params"`
	// InformationalHidden, on a view whose params leave informational
	// findings out (informational=false), is how many it leaves out: the
	// total of the same params with informational=true.
	InformationalHidden *int64 `json:"informational_hidden,omitempty"`
	// Capped is set with count=capped when more findings match than count
	// (10,000) says.
	Capped bool `json:"capped,omitempty"`
	// InformationalHiddenCapped is Capped for informational_hidden.
	InformationalHiddenCapped bool `json:"informational_hidden_capped,omitempty"`
}

// FindingQuickViewsResponse is the response of GET /findings/quick-views.
type FindingQuickViewsResponse struct {
	Views []FindingQuickViewResponse `json:"views"`
	// IncludeInformational is whether the work views (active, my_queue,
	// sla_breached) show informational findings for this caller: their own
	// preference, else the organization's default. When false their params
	// carry informational=false. needs_triage always does.
	IncludeInformational bool      `json:"include_informational"`
	AsOf                 time.Time `json:"as_of"`
}

// FindingQuickViews handles GET /api/v1/findings/quick-views
// @Summary      Findings quick-view counts
// @Description  The built-in quick views of the findings list with the caller's count of each, in display order:
// @Description  active, needs_triage, my_queue, sla_breached, pending_approval, accepted_expiring, closed, my_team,
// @Description  my_due_soon, my_accepted_expiring, actionable (open P0 and P1), known_exploited (open, on the known
// @Description  exploited list), waiting_check, waiting_fix, being_retested (the open findings that wait for a
// @Description  check, wait to be fixed or have a retest running; with turn=approver they add up to active). Each view
// @Description  carries the GET /findings query string (params) that lists it; its count is that list's total for
// @Description  the same caller (tenant, data scope and pentest membership applied). At most three count statements and two size probes,
// @Description  5 s limit each:
// @Description  when it runs out the answer is still 200 with every view and its params, without count and
// @Description  informational_hidden (absent, never 0), and Cache-Control: no-store; the lists the params open
// @Description  can still be read. Responses with counts may be cached privately for 60 s. The work views (active, my_queue,
// @Description  sla_breached) leave informational findings out (informational=false) unless the caller's preference,
// @Description  else the organization's default, includes them; needs_triage always leaves them out.
// @Description  practice is the list's practice view the counts are taken under (vulnerabilities, the list's
// @Description  default and the dashboards' population: every finding but compliance checks; all; or one practice).
// @Description  count=capped stops each count at 10,000; a view with more carries capped: true
// @Description  (informational_hidden_capped for informational_hidden). Any other count value is 400.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        practice  query  string  false  "Practice view: vulnerabilities (default), all, or a practice"
// @Param        views     query  string  false  "Comma-separated view keys to count (default: every view); unknown keys are ignored. to_review (waits for the caller's check) and to_review_free (waits for a check, nobody has it) are counted only when named"
// @Param        count     query  string  false  "capped: stop each count at 10,000"  Enums(capped)
// @Success      200  {object}  FindingQuickViewsResponse
// @Failure      400  {object}  apierror.Response
// @Failure      401  {object}  apierror.Response
// @Failure      403  {object}  apierror.Response
// @Router       /findings/quick-views [get]
func (h *VulnerabilityHandler) FindingQuickViews(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var memberChoice *bool
	if u := middleware.GetLocalUser(ctx); u != nil {
		memberChoice = u.Preferences().FindingsIncludeInformational
	}
	include := h.service.IncludeInformational(ctx, middleware.GetTenantID(ctx), memberChoice)
	q := r.URL.Query()
	capped, ok := findingListCount(w, q)
	if !ok {
		return
	}
	var keys []string
	if raw := q.Get("views"); raw != "" {
		keys = strings.Split(raw, ",")
	}
	views, err := h.service.CountQuickViewsIn(ctx, filterCaller(r), include, q.Get("practice"), keys, capped)
	if errors.Is(err, vulnerability.ErrFindingCountTimeout) {
		h.logger.Warn("finding quick view counts ran out of time; answered without counts")
		writeQuickViews(w, include, uncountedQuickViews(include, keys), "no-store")
		return
	}
	if err != nil {
		if errors.Is(err, shared.ErrValidation) {
			apierror.BadRequest("practice must be vulnerabilities, all or one practice").WriteJSON(w)
			return
		}
		h.logger.Error("failed to count finding quick views", "error", logger.SanitizeError(err))
		apierror.InternalError(err).WriteJSON(w)
		return
	}
	out := make([]FindingQuickViewResponse, len(views))
	for i, v := range views {
		out[i] = FindingQuickViewResponse{Key: v.Key, Count: &v.Count, Params: v.Params, InformationalHidden: v.InformationalHidden,
			Capped: v.Capped, InformationalHiddenCapped: v.HiddenCapped}
	}
	writeQuickViews(w, include, out, "private, max-age=60")
}

// uncountedQuickViews is the views with their params and no counts.
func uncountedQuickViews(include bool, keys []string) []FindingQuickViewResponse {
	views := vulnerability.FindingQuickViewsOf(include, keys)
	out := make([]FindingQuickViewResponse, len(views))
	for i, v := range views {
		out[i] = FindingQuickViewResponse{Key: v.Key, Params: v.Params}
	}
	return out
}

func writeQuickViews(w http.ResponseWriter, include bool, views []FindingQuickViewResponse, cacheControl string) {
	resp := FindingQuickViewsResponse{Views: views, IncludeInformational: include, AsOf: time.Now().UTC()}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", cacheControl)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}
