package handler

// Suggested rules for the add-rule forms
// (server/docs/architecture/rule-suggestions.md): one read-only route per
// rule kind, gated by that kind's read permission. Data suggestions count
// only the assets the caller may list; when the caller's data scope cannot
// be resolved the answer holds templates only (fail closed).

import (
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
	h.serve(w, r, rulesuggest.KindScanApproval)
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
	h.serve(w, r, rulesuggest.KindLicensePolicy)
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
	h.serveReq(w, r, rulesuggest.Request{Kind: rulesuggest.KindGroupScope, GroupID: gid}, "Group")
}

// ScanWindow handles GET /api/v1/rule-suggestions/scan-window.
// @Summary      Suggested scan window policies
// @Description  Ready blackouts for the new-policy form: business hours for the production-like tags and critical assets the caller may list, then templates (no intrusive scans in business hours, no active scans of production in business hours), minus what an existing blackout already covers. Every one is marked tighten. Read-only; needs scans:read.
// @Tags         Scans
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/scan-window [get]
func (h *RuleSuggestionHandler) ScanWindow(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindScanWindow)
}

// SLAPolicy handles GET /api/v1/rule-suggestions/sla-policy.
// @Summary      Suggested SLA policies
// @Description  Ready windows for the new SLA policy form: a cap for known exploited vulnerabilities and shorter windows when such findings or critical findings are open, then a common compliance baseline, minus what an active policy already covers. Every one is marked tighten. Read-only; needs settings:sla:read.
// @Tags         SLA
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/sla-policy [get]
func (h *RuleSuggestionHandler) SLAPolicy(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindSLAPolicy)
}

// Assignment handles GET /api/v1/rule-suggestions/assignment.
// @Summary      Suggested finding assignment rules
// @Description  Ready conditions for the new assignment rule form (the person picks the team): critical and high findings, and findings on the asset types the caller's assets have, minus conditions an existing rule already uses. Read-only; needs assignment rules read.
// @Tags         Groups
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/assignment [get]
func (h *RuleSuggestionHandler) Assignment(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindAssignment)
}

// Suppression handles GET /api/v1/rule-suggestions/suppression.
// @Summary      Suggested suppression rules
// @Description  Ready exceptions that repeat a decision the organization already made: scanner rules with at least three visible findings closed as false positive (or accepted) and none fixed, with how many open findings of the rule the exception would hide, minus rules an existing exception (pending, approved or rejected) already matches. No templates. Use only fills the form; the exception still needs a reason and approval. Read-only; needs suppressions read.
// @Tags         Suppressions
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/suppression [get]
func (h *RuleSuggestionHandler) Suppression(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindSuppression)
}

// Priority handles GET /api/v1/rule-suggestions/priority.
// @Summary      Suggested priority rules
// @Description  Ready P0 priority rules (known exploited on a crown jewel or a public asset, EPSS of 50% or more on a crown jewel), first with the open findings each would match, minus what an existing P0 rule already covers. Only P0 is suggested: a lower class could lower a finding. Read-only; needs priority rules read.
// @Tags         Findings
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/priority [get]
func (h *RuleSuggestionHandler) Priority(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindPriority)
}

// ScopeExclusion handles GET /api/v1/rule-suggestions/scope-exclusion.
// @Summary      Suggested scope exclusions
// @Description  Ready "not ours" exclusions for the domains, addresses and repositories a person already marked as not the organization's, minus what an exclusion already names or covers. No templates. Read-only; needs scope read.
// @Tags         Scope
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/scope-exclusion [get]
func (h *RuleSuggestionHandler) ScopeExclusion(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindScopeExclusion)
}

// CIGate handles GET /api/v1/rule-suggestions/ci-gate.
// @Summary      Suggested CI gate policies
// @Description  Ready repository gate policies (enforce, fail on high and above and on known exploited findings) when the organization's own policy is weaker: first for the repositories with the most open critical or high findings that have no policy of their own, then one for a repository the person picks. Every one is marked tighten; nothing when the organization's policy is already as strict. Read-only; needs scans:ci:read.
// @Tags         CI
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/ci-gate [get]
func (h *RuleSuggestionHandler) CIGate(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindCIGate)
}

// TicketRouting handles GET /api/v1/rule-suggestions/ticket-routing?integration_id=.
// @Summary      Suggested ticket routing rules
// @Description  Ready routing conditions for a ticketing integration (the person picks the project): critical and high findings, findings on external, cloud, partner, vendor or shadow assets and on critical assets, with the open findings each matches, minus conditions a routing rule of the integration already uses. Read-only; needs integrations:read. An integration of another organization, or one that is not a ticketing integration, answers 404.
// @Tags         Integrations
// @Produce      json
// @Param        integration_id  query     string  true  "Ticketing integration id"
// @Success      200             {object}  RuleSuggestionsResponse
// @Failure      400             {object}  apierror.Error
// @Failure      403             {object}  apierror.Error
// @Failure      404             {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/ticket-routing [get]
func (h *RuleSuggestionHandler) TicketRouting(w http.ResponseWriter, r *http.Request) {
	id, err := shared.IDFromString(r.URL.Query().Get("integration_id"))
	if err != nil || id.IsZero() {
		apierror.BadRequest("integration_id must be an integration id").WriteJSON(w)
		return
	}
	h.serveReq(w, r, rulesuggest.Request{Kind: rulesuggest.KindTicketRouting, ObjectID: id}, "Integration")
}

// ContentRule handles GET /api/v1/rule-suggestions/content-rule.
// @Summary      Suggested detection rules
// @Description  Ready sensitive-information rules that flag a web page showing the organization's internal host names: one per internal domain of the caller's assets, then one for names under .internal, .corp, .local, .lan or .intranet, minus what an organization rule already keys on. Every one is marked tighten. Read-only; needs content packs read.
// @Tags         Detection rules
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/content-rule [get]
func (h *RuleSuggestionHandler) ContentRule(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindContentRule)
}

// TicketMapping handles GET /api/v1/rule-suggestions/ticket-mapping.
// @Summary      Suggested ticket field mappings
// @Description  Ready destinations for the new-mapping form: the Jira projects the organization's ticketing integrations already send findings to (the default project and every routing rule's project) that have no finding field mapping yet. The person picks the issue type. Read-only; needs integrations:read.
// @Tags         Integrations
// @Produce      json
// @Success      200  {object}  RuleSuggestionsResponse
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /rule-suggestions/ticket-mapping [get]
func (h *RuleSuggestionHandler) TicketMapping(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, rulesuggest.KindTicketMapping)
}

func (h *RuleSuggestionHandler) serve(w http.ResponseWriter, r *http.Request, kind rulesuggest.Kind) {
	h.serveReq(w, r, rulesuggest.Request{Kind: kind}, "Rule list")
}

// serveReq answers one request; notFound names what a not found error is
// about (a team or an integration of another organization).
func (h *RuleSuggestionHandler) serveReq(w http.ResponseWriter, r *http.Request, req rulesuggest.Request, notFound string) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tid.IsZero() {
		apierror.BadRequest("Tenant context required").WriteJSON(w)
		return
	}
	if h.scope != nil {
		scope, serr := h.scope.Resolve(r.Context(), tid)
		if serr != nil {
			h.logger.Warn("rule suggestions: data scope", "error", logger.SanitizeError(serr))
		} else {
			req.Scope, req.WithData = scope, true
		}
	}
	res, err := h.svc.Suggest(r.Context(), tid, req)
	if err != nil {
		// Not found is only a team or an integration of another organization.
		apierror.WriteServiceError(w, h.logger, err, notFound)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
