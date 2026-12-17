package handler

// Suggested rules for the add-rule forms
// (server/docs/architecture/rule-suggestions.md): one read-only route per
// rule kind, gated by that kind's read permission. Data suggestions count
// only the assets the caller may list; when the caller's data scope cannot
// be resolved the answer holds templates only (fail closed).

import (
	"errors"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// RuleSuggestionHandler serves the suggestions.
type RuleSuggestionHandler struct {
	svc    *rulesuggest.Service
	scope  DataScopeEnforcer
	logger *logger.Logger
}

// NewRuleSuggestionHandler creates the handler. scope nil: templates only.
func NewRuleSuggestionHandler(svc *rulesuggest.Service, scope DataScopeEnforcer, log *logger.Logger) *RuleSuggestionHandler {
	return &RuleSuggestionHandler{svc: svc, scope: scope, logger: log.With("handler", "rule_suggestions")}
}

// RuleSuggestionsResponse is the list for one rule kind (rulesuggest.Result).
type RuleSuggestionsResponse = rulesuggest.Result

// ScanApproval handles GET /api/v1/rule-suggestions/scan-approval.
// @Summary      Suggested scan approval rules
// @Description  Ready rules for the add-rule form of the scan approval settings: rules from the organization's data first (its production-like tags, crown jewels, high-criticality assets), then the Standard preset's rules, minus what an existing rule already covers. Every one is marked tighten. Read-only; needs scans:read.
// @Tags         Scans
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/scan-approval [get]
func (h *RuleSuggestionHandler) ScanApproval(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindScanApproval, shared.ID{})
}

// LicensePolicy handles GET /api/v1/rule-suggestions/license-policy.
// @Summary      Suggested license policy rules
// @Description  Ready rules for the license policy: the copyleft, weak copyleft and proprietary licenses the organization's packages declare, then rules by category, minus what an existing rule already matches. A deny rule is marked tighten. Read-only; needs settings:read.
// @Tags         Tenants
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/license-policy [get]
func (h *RuleSuggestionHandler) LicensePolicy(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindLicensePolicy, shared.ID{})
}

// GroupScope handles GET /api/v1/rule-suggestions/group-scope?group_id=.
// @Summary      Suggested team scope rules
// @Description  Ready rules for a team's scope rules: the tags (a tag naming the team first) and asset groups of the assets the caller may list, then a rule on the team's own name as a tag, minus what the team's rules already match. Read-only; needs groups:read. A team of another organization answers 404.
// @Tags         Groups
// @Produce      json
// @Param        group_id  query     string  true  "Team id"
// @Success      200       {object}  RuleSuggestionsResponse
// @Failure      400       {object}  apierror.Error
// @Failure      403       {object}  apierror.Error
// @Failure      404       {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/group-scope [get]
func (h *RuleSuggestionHandler) GroupScope(w http.ResponseWriter, r *http.Request) {
	gid, err := shared.IDFromString(r.URL.Query().Get("group_id"))
	if err != nil || gid.IsZero() {
		apierror.BadRequest("group_id must be a team id").WriteJSON(w)
		return
	}
	h.serve(w, r, rulesuggest.KindGroupScope, gid)
}

func (h *RuleSuggestionHandler) serve(w http.ResponseWriter, r *http.Request, kind rulesuggest.Kind, groupID shared.ID) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tid.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	req := rulesuggest.Request{Kind: kind, GroupID: groupID}
	if h.scope != nil {
		scope, serr := h.scope.Resolve(r.Context(), tid)
		if serr != nil {
			h.logger.Warn("rule suggestions: data scope", "error", logger.SanitizeError(serr))
		} else {
			req.Scope, req.WithData = scope, true
		}
	}
	res, err := h.svc.Suggest(r.Context(), tid, req)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, res)
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Group").WriteJSON(w)
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest("invalid rule suggestion request").WriteJSON(w)
	default:
		h.logger.Error("rule suggestions", "kind", string(kind), "error", logger.SanitizeError(err))
		apierror.InternalServerError("could not build the rule suggestions").WriteJSON(w)
	}
}
