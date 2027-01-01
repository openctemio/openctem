package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/finding"
	retestapp "github.com/openctemio/openctem/server/internal/app/retest"
	savedviewapp "github.com/openctemio/openctem/server/internal/app/savedview"
	"github.com/openctemio/openctem/server/internal/app/validation"
	"github.com/openctemio/openctem/server/internal/infra/http/filterquery"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/savedview"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// ValidationRunner dispatches a CTEM Stage-4 validation job for a finding,
// under the retest limits, and returns the command ID it was queued under.
// Implemented by *retest.ProofOfFix.
type ValidationRunner interface {
	ValidateNow(ctx context.Context, tenantID, findingID shared.ID) (shared.ID, error)
}

// FindingActionsHandler handles closed-loop finding lifecycle operations.
type FindingActionsHandler struct {
	service          *finding.FindingActionsService
	validationRunner ValidationRunner
	savedViews       *savedviewapp.Service
	logger           *logger.Logger
}

// NewFindingActionsHandler creates a new FindingActionsHandler.
func NewFindingActionsHandler(svc *finding.FindingActionsService, log *logger.Logger) *FindingActionsHandler {
	return &FindingActionsHandler{service: svc, logger: log}
}

// SetValidationRunner wires the validation-run service. When unset, the
// validate endpoint responds 503 (feature not configured).
func (h *FindingActionsHandler) SetValidationRunner(r ValidationRunner) {
	h.validationRunner = r
}

// SetSavedViews wires saved views, for ?view=<id> on the grouped view.
func (h *FindingActionsHandler) SetSavedViews(svc *savedviewapp.Service) {
	h.savedViews = svc
}

// --- Group View ---

// findingGroupByDimensions are exactly the dimensions the repository implements
// (FindingRepository.ListFindingGroups). The list had drifted: it rejected
// owner_id, component_id and finding_type, which the UI offers, with 400 and
// let status and type through to a 500.
var findingGroupByDimensions = map[string]bool{
	"cve_id": true, "rule_id": true, "asset_id": true, "owner_id": true, "component_id": true,
	"severity": true, "source": true, "finding_type": true, "family": true,
}

// findingGroupsRoute is GET /findings/groups on the list query contract:
// the same filter params (and old aliases) as GET /findings, plus group_by.
func (h *FindingActionsHandler) findingGroupsRoute() filterquery.Route {
	return filterquery.Route{
		Name:         "GET /findings/groups",
		Registry:     vulnerability.FindingFields,
		Options:      filterspec.Options{Unknown: filterspec.UnknownStrict, Extra: []string{"group_by"}},
		DeprecatedAt: findingsListDeprecatedAt,
		SunsetAt:     findingsListSunsetAt,
		Logger:       h.logger,
	}
}

// ListFindingGroups handles GET /api/v1/findings/groups
// @Summary      Group findings
// @Description  Findings grouped by one dimension, with per-group counts. Takes every filter param of GET /findings
// @Description , so a grouped view counts exactly the rows the list shows.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        group_by  query  string  false  "cve_id (default), rule_id, asset_id, owner_id, component_id, severity, source, finding_type, family"
// filterspec-params: findings GET /findings/groups
// @Param  id  query  []string  false  "id: any of (comma list)"  collectionFormat(csv)
// @Param  id_not  query  []string  false  "id: none of (comma list)"  collectionFormat(csv)
// @Param  asset_id  query  []string  false  "asset id: any of (comma list)"  collectionFormat(csv)
// @Param  asset_id_not  query  []string  false  "asset id: none of (comma list)"  collectionFormat(csv)
// @Param  branch_id  query  []string  false  "branch id: any of (comma list)"  collectionFormat(csv)
// @Param  open_on_branch_id  query  []string  false  "open on branch id: any of (comma list)"  collectionFormat(csv)
// @Param  fixed_on_branch_id  query  []string  false  "fixed on branch id: any of (comma list)"  collectionFormat(csv)
// @Param  fixed_on_default_open_on_protected  query  boolean  false  "fixed on default open on protected equals"
// @Param  branch_only  query  boolean  false  "branch only equals"
// @Param  out_of_scope  query  string  false  "findings hidden because their asset is not ours, retired or archived: exclude (the default), only or include equals"  Enums(exclude, only, include)
// @Param  component_id  query  []string  false  "component id: any of (comma list)"  collectionFormat(csv)
// @Param  component_id_not  query  []string  false  "component id: none of (comma list)"  collectionFormat(csv)
// @Param  vulnerability_id  query  []string  false  "vulnerability id: any of (comma list)"  collectionFormat(csv)
// @Param  vulnerability_id_not  query  []string  false  "vulnerability id: none of (comma list)"  collectionFormat(csv)
// @Param  severity  query  []string  false  "severity: any of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, info, none)
// @Param  severity_not  query  []string  false  "severity: none of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, info, none)
// @Param  informational  query  boolean  false  "informational equals"
// @Param  status  query  []string  false  "status: any of (comma list)"  collectionFormat(csv)  Enums(new, confirmed, in_progress, fix_applied, resolved, false_positive, accepted, duplicate, draft, in_review)
// @Param  status_not  query  []string  false  "status: none of (comma list)"  collectionFormat(csv)  Enums(new, confirmed, in_progress, fix_applied, resolved, false_positive, accepted, duplicate, draft, in_review)
// @Param  observation  query  []string  false  "observation: any of (comma list)"  collectionFormat(csv)  Enums(present, stale)
// @Param  observation_not  query  []string  false  "observation: none of (comma list)"  collectionFormat(csv)  Enums(present, stale)
// @Param  validation  query  []string  false  "validation: any of (comma list)"  collectionFormat(csv)  Enums(reproducible, not_reproducible)
// @Param  validation_not  query  []string  false  "validation: none of (comma list)"  collectionFormat(csv)  Enums(reproducible, not_reproducible)
// @Param  state  query  string  false  "state equals"  Enums(open, fixed, dispositioned, closed, all)
// @Param  source  query  []string  false  "source: any of (comma list)"  collectionFormat(csv)  Enums(sast, dast, sca, secret, iac, container, cspm, easm, va, rasp, waf, siem, manual, pentest, bug_bounty, red_team, audit, incident, external, threat_intel, vendor, sarif, sca_tool)
// @Param  source_not  query  []string  false  "source: none of (comma list)"  collectionFormat(csv)  Enums(sast, dast, sca, secret, iac, container, cspm, easm, va, rasp, waf, siem, manual, pentest, bug_bounty, red_team, audit, incident, external, threat_intel, vendor, sarif, sca_tool)
// @Param  sla_status  query  []string  false  "sla status: any of (comma list)"  collectionFormat(csv)  Enums(on_track, warning, overdue, exceeded, not_applicable)
// @Param  sla_status_not  query  []string  false  "sla status: none of (comma list)"  collectionFormat(csv)  Enums(on_track, warning, overdue, exceeded, not_applicable)
// @Param  priority_class  query  []string  false  "priority class: any of (comma list)"  collectionFormat(csv)  Enums(P0, P1, P2, P3)
// @Param  priority_class_not  query  []string  false  "priority class: none of (comma list)"  collectionFormat(csv)  Enums(P0, P1, P2, P3)
// @Param  cve_id  query  []string  false  "cve id: any of (comma list)"  collectionFormat(csv)
// @Param  cve_id_null  query  boolean  false  "cve id is unset (true) or set (false)"
// @Param  cve_id_not  query  []string  false  "cve id: none of (comma list)"  collectionFormat(csv)
// @Param  family  query  []string  false  "family: any of (comma list)"  collectionFormat(csv)
// @Param  family_not  query  []string  false  "family: none of (comma list)"  collectionFormat(csv)
// @Param  finding_type  query  []string  false  "finding type: any of (comma list)"  collectionFormat(csv)  Enums(vulnerability, secret, misconfiguration, compliance, web3, license)
// @Param  finding_type_not  query  []string  false  "finding type: none of (comma list)"  collectionFormat(csv)  Enums(vulnerability, secret, misconfiguration, compliance, web3, license)
// @Param  practice  query  []string  false  "practice: any of (comma list)"  collectionFormat(csv)  Enums(aspm, infra, external, cloud, compliance, offensive, identity, runtime, other)
// @Param  practice_not  query  []string  false  "practice: none of (comma list)"  collectionFormat(csv)  Enums(aspm, infra, external, cloud, compliance, offensive, identity, runtime, other)
// @Param  verification_state  query  []string  false  "verification state: any of (comma list)"  collectionFormat(csv)  Enums(unchecked, held, verified, not_reproduced)
// @Param  verification_state_not  query  []string  false  "verification state: none of (comma list)"  collectionFormat(csv)  Enums(unchecked, held, verified, not_reproduced)
// @Param  compliance_result  query  []string  false  "compliance result: any of (comma list)"  collectionFormat(csv)  Enums(pass, fail, manual, not_applicable, error, unknown)
// @Param  compliance_result_not  query  []string  false  "compliance result: none of (comma list)"  collectionFormat(csv)  Enums(pass, fail, manual, not_applicable, error, unknown)
// @Param  compliance_level  query  []integer  false  "compliance level: any of (comma list)"  collectionFormat(csv)
// @Param  compliance_level_null  query  boolean  false  "compliance level is unset (true) or set (false)"
// @Param  compliance_level_not  query  []integer  false  "compliance level: none of (comma list)"  collectionFormat(csv)
// @Param  compliance_level_gte  query  integer  false  "compliance level at least"
// @Param  compliance_level_lte  query  integer  false  "compliance level at most"
// @Param  is_in_kev  query  boolean  false  "is in kev equals"
// @Param  kev_ransomware  query  boolean  false  "kev ransomware equals"
// @Param  kev_past_due  query  boolean  false  "kev past due equals"
// @Param  is_reachable  query  boolean  false  "is reachable equals"
// @Param  epss_score_gte  query  number  false  "epss score at least"
// @Param  epss_score_lte  query  number  false  "epss score at most"
// @Param  epss_score_gt  query  number  false  "epss score greater than"
// @Param  epss_score_lt  query  number  false  "epss score less than"
// @Param  tool_name  query  []string  false  "tool name: any of (comma list)"  collectionFormat(csv)
// @Param  tool_name_not  query  []string  false  "tool name: none of (comma list)"  collectionFormat(csv)
// @Param  rule_id  query  []string  false  "rule id: any of (comma list)"  collectionFormat(csv)
// @Param  rule_id_not  query  []string  false  "rule id: none of (comma list)"  collectionFormat(csv)
// @Param  scan_id  query  []string  false  "scan id: any of (comma list)"  collectionFormat(csv)
// @Param  scan_id_not  query  []string  false  "scan id: none of (comma list)"  collectionFormat(csv)
// @Param  seen_by_sensor_id  query  []string  false  "seen by sensor id: any of (comma list)"  collectionFormat(csv)
// @Param  seen_by_scan_id  query  []string  false  "seen by scan id: any of (comma list)"  collectionFormat(csv)
// @Param  seen_in_run_id  query  []string  false  "seen in run id: any of (comma list)"  collectionFormat(csv)
// @Param  notification_group_id  query  []string  false  "notification group id: any of (comma list)"  collectionFormat(csv)
// @Param  p0_by_scoring_change  query  []integer  false  "p0 by scoring change: any of (comma list)"  collectionFormat(csv)
// @Param  seen_by_tool  query  []string  false  "seen by tool: any of (comma list)"  collectionFormat(csv)
// @Param  seen_by_channel  query  []string  false  "seen by channel: any of (comma list)"  collectionFormat(csv)  Enums(scan, task, sensor, upload, ci, connector, platform, unknown)
// @Param  seen_from_outside  query  boolean  false  "seen from outside equals"
// @Param  retired_source_only  query  boolean  false  "retired source only equals"
// @Param  file_path  query  string  false  "file path contains"
// @Param  file_path_contains  query  string  false  "file path contains"
// @Param  description  query  string  false  "description contains"
// @Param  description_contains  query  string  false  "description contains"
// @Param  asset_tag  query  []string  false  "asset tag: any of (comma list)"  collectionFormat(csv)
// @Param  asset_tag_not  query  []string  false  "asset tag: none of (comma list)"  collectionFormat(csv)
// @Param  asset_type  query  []string  false  "asset type: any of (comma list)"  collectionFormat(csv)  Enums(domain, subdomain, ip_address, certificate, service, application, host, cloud_account, container, kubernetes, repository, identity, database, storage, network, unclassified)
// @Param  asset_type_not  query  []string  false  "asset type: none of (comma list)"  collectionFormat(csv)  Enums(domain, subdomain, ip_address, certificate, service, application, host, cloud_account, container, kubernetes, repository, identity, database, storage, network, unclassified)
// @Param  asset_domain  query  []string  false  "asset domain (example.com: the name and every asset under it; *.example.com: only under it): any of (comma list)"  collectionFormat(csv)
// @Param  asset_domain_not  query  []string  false  "asset domain (example.com: the name and every asset under it; *.example.com: only under it): none of (comma list)"  collectionFormat(csv)
// @Param  asset_name  query  []string  false  "asset name pattern (* any characters, ? one; at most 3 wildcards): any of (comma list)"  collectionFormat(csv)
// @Param  asset_name_not  query  []string  false  "asset name pattern (* any characters, ? one; at most 3 wildcards): none of (comma list)"  collectionFormat(csv)
// @Param  asset_ip  query  []string  false  "asset IP address or CIDR range (10.0.0.0/8): any of (comma list)"  collectionFormat(csv)
// @Param  asset_group_id  query  []string  false  "asset group id: any of (comma list)"  collectionFormat(csv)
// @Param  related_to  query  string  false  "related to equals"  Enums(me, my_team)
// @Param  cvss_score_gte  query  number  false  "cvss score at least"
// @Param  cvss_score_lte  query  number  false  "cvss score at most"
// @Param  cvss_score_gt  query  number  false  "cvss score greater than"
// @Param  cvss_score_lt  query  number  false  "cvss score less than"
// @Param  first_detected_at_gte  query  string  false  "first detected at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  first_detected_at_lte  query  string  false  "first detected at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  first_detected_at_gt  query  string  false  "first detected at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  first_detected_at_lt  query  string  false  "first detected at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_gte  query  string  false  "sla deadline at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_lte  query  string  false  "sla deadline at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_gt  query  string  false  "sla deadline greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_lt  query  string  false  "sla deadline less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_gte  query  string  false  "last seen at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_lte  query  string  false  "last seen at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_gt  query  string  false  "last seen at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_lt  query  string  false  "last seen at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_gte  query  string  false  "resolved at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_lte  query  string  false  "resolved at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_gt  query  string  false  "resolved at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_lt  query  string  false  "resolved at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_by_null  query  boolean  false  "resolved by is unset (true) or set (false)"
// @Param  last_reopened_at_gte  query  string  false  "last reopened at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_reopened_at_lte  query  string  false  "last reopened at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_reopened_at_gt  query  string  false  "last reopened at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_reopened_at_lt  query  string  false  "last reopened at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  network_port  query  []integer  false  "network port: any of (comma list)"  collectionFormat(csv)
// @Param  network_port_not  query  []integer  false  "network port: none of (comma list)"  collectionFormat(csv)
// @Param  network_port_gte  query  integer  false  "network port at least"
// @Param  network_port_lte  query  integer  false  "network port at most"
// @Param  network_transport  query  []string  false  "network transport: any of (comma list)"  collectionFormat(csv)  Enums(tcp, udp, sctp)
// @Param  network_transport_not  query  []string  false  "network transport: none of (comma list)"  collectionFormat(csv)  Enums(tcp, udp, sctp)
// @Param  network_service  query  []string  false  "network service: any of (comma list)"  collectionFormat(csv)
// @Param  network_service_not  query  []string  false  "network service: none of (comma list)"  collectionFormat(csv)
// @Param  assigned_to  query  []string  false  "assigned to: any of (comma list)"  collectionFormat(csv)
// @Param  assigned_to_null  query  boolean  false  "assigned to is unset (true) or set (false)"
// @Param  assigned_to_not  query  []string  false  "assigned to: none of (comma list)"  collectionFormat(csv)
// @Param  asset_criticality  query  []string  false  "asset criticality: any of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, none)
// @Param  asset_criticality_not  query  []string  false  "asset criticality: none of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, none)
// @Param  asset_crown_jewel  query  boolean  false  "asset crown jewel equals"
// @Param  asset_owner_id  query  []string  false  "asset owner id: any of (comma list)"  collectionFormat(csv)
// @Param  asset_owner_id_null  query  boolean  false  "asset owner id is unset (true) or set (false)"
// @Param  no_owner  query  boolean  false  "no owner equals"
// @Param  exploit_available  query  boolean  false  "exploit available equals"
// @Param  pending_approval  query  boolean  false  "pending approval equals"
// @Param  pending_severity_change  query  boolean  false  "pending severity change equals"
// @Param  turn  query  []string  false  "turn: any of (comma list)"  collectionFormat(csv)  Enums(check, fix, approver, platform)
// @Param  reviewer  query  string  false  "reviewer equals"  Enums(me, nobody)
// @Param  reviewer_id  query  []string  false  "reviewer id: any of (comma list)"  collectionFormat(csv)
// @Param  triaged_by  query  string  false  "triaged by equals"  Enums(me)
// @Param  triaged_by_id  query  []string  false  "triaged by id: any of (comma list)"  collectionFormat(csv)
// @Param  decided_alone  query  boolean  false  "decided alone equals"
// @Param  ai_checked  query  boolean  false  "ai checked equals"
// @Param  takes_ai_result  query  boolean  false  "takes ai result equals"
// @Param  ai_result  query  []string  false  "ai result: any of (comma list)"  collectionFormat(csv)  Enums(real, false_positive, duplicate, needs_person, not_enough_data, fix_holds, fix_fails)
// @Param  via  query  string  false  "AI agent (any: any AI agent; a label id: that AI agent or API key) equals"
// @Param  acceptance_expires_at_gte  query  string  false  "acceptance expires at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  acceptance_expires_at_lte  query  string  false  "acceptance expires at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  acceptance_expires_at_gt  query  string  false  "acceptance expires at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  acceptance_expires_at_lt  query  string  false  "acceptance expires at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_gte  query  string  false  "created at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_lte  query  string  false  "created at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_gt  query  string  false  "created at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_lt  query  string  false  "created at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_gte  query  string  false  "updated at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_lte  query  string  false  "updated at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_gt  query  string  false  "updated at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_lt  query  string  false  "updated at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// end filterspec-params
// @Param        view   query  string  false  "Saved view ID: its filter, with the other params overriding it field by field"
// @Param        q         query  string  false  "Matches title, file path, rule id, CVE id (exact) and asset name"
// @Param        sort      query  string  false  "Ignored by groups (accepted for URL parity with the list)"
// @Param        page      query  int     false  "Page number"  default(1)
// @Param        per_page  query  int     false  "Groups per page"  default(50)
// @Success      200  {object}  map[string]interface{}
// @Failure      400  {object}  apierror.Response
// @Failure      503  {object}  apierror.Response  "QUERY_TIMEOUT: the grouping ran out of time; narrow the search or filters"
// @Router       /findings/groups [get]
func (h *FindingActionsHandler) ListFindingGroups(w http.ResponseWriter, r *http.Request) {
	groupBy := r.URL.Query().Get("group_by")
	if groupBy == "" {
		groupBy = "cve_id"
	} else if !findingGroupByDimensions[groupBy] {
		apierror.BadRequest("Invalid group_by value").WriteJSON(w)
		return
	}
	q := r.URL.Query()
	if !rewriteBranchStatus(w, q) {
		return
	}
	spec, ok := h.findingGroupsRoute().ParseValues(w, r, q)
	if !ok {
		return
	}
	if spec, ok = applySavedView(h.savedViews, savedview.PageFindings, w, r, spec); !ok {
		return
	}
	perPage := spec.PerPage
	if perPage == 0 {
		perPage = 50
	}

	result, err := h.service.ListFindingGroupsBySpec(r.Context(), filterCaller(r), groupBy, spec, pagination.New(spec.Page, perPage))
	if err != nil {
		if _, isFilter := filterspec.AsError(err); isFilter {
			filterquery.WriteError(w, err)
			return
		}
		h.handleError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, map[string]any{
		"data": result.Data,
		"pagination": map[string]any{
			"total":    result.Total,
			"page":     result.Page,
			"per_page": result.PerPage,
		},
	})
}

// --- Related CVEs ---

// GetRelatedCVEs handles GET /api/v1/findings/related-cves/{cveId}
// @Summary      Related CVEs
// @Description  CVEs sharing a component with the given CVE, among the open findings the filter selects
// @Description  (the params of GET /findings). The source CVE's components come only from findings
// @Description  the caller may see.
// @Tags         Findings
// @Produce      json
// @Security     BearerAuth
// @Param        cveId  path  string  true  "CVE id"
// filterspec-params: findings GET /findings/related-cves/{cveId}
// @Param  id  query  []string  false  "id: any of (comma list)"  collectionFormat(csv)
// @Param  id_not  query  []string  false  "id: none of (comma list)"  collectionFormat(csv)
// @Param  asset_id  query  []string  false  "asset id: any of (comma list)"  collectionFormat(csv)
// @Param  asset_id_not  query  []string  false  "asset id: none of (comma list)"  collectionFormat(csv)
// @Param  branch_id  query  []string  false  "branch id: any of (comma list)"  collectionFormat(csv)
// @Param  open_on_branch_id  query  []string  false  "open on branch id: any of (comma list)"  collectionFormat(csv)
// @Param  fixed_on_branch_id  query  []string  false  "fixed on branch id: any of (comma list)"  collectionFormat(csv)
// @Param  fixed_on_default_open_on_protected  query  boolean  false  "fixed on default open on protected equals"
// @Param  branch_only  query  boolean  false  "branch only equals"
// @Param  out_of_scope  query  string  false  "findings hidden because their asset is not ours, retired or archived: exclude (the default), only or include equals"  Enums(exclude, only, include)
// @Param  component_id  query  []string  false  "component id: any of (comma list)"  collectionFormat(csv)
// @Param  component_id_not  query  []string  false  "component id: none of (comma list)"  collectionFormat(csv)
// @Param  vulnerability_id  query  []string  false  "vulnerability id: any of (comma list)"  collectionFormat(csv)
// @Param  vulnerability_id_not  query  []string  false  "vulnerability id: none of (comma list)"  collectionFormat(csv)
// @Param  severity  query  []string  false  "severity: any of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, info, none)
// @Param  severity_not  query  []string  false  "severity: none of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, info, none)
// @Param  informational  query  boolean  false  "informational equals"
// @Param  status  query  []string  false  "status: any of (comma list)"  collectionFormat(csv)  Enums(new, confirmed, in_progress, fix_applied, resolved, false_positive, accepted, duplicate, draft, in_review)
// @Param  status_not  query  []string  false  "status: none of (comma list)"  collectionFormat(csv)  Enums(new, confirmed, in_progress, fix_applied, resolved, false_positive, accepted, duplicate, draft, in_review)
// @Param  observation  query  []string  false  "observation: any of (comma list)"  collectionFormat(csv)  Enums(present, stale)
// @Param  observation_not  query  []string  false  "observation: none of (comma list)"  collectionFormat(csv)  Enums(present, stale)
// @Param  validation  query  []string  false  "validation: any of (comma list)"  collectionFormat(csv)  Enums(reproducible, not_reproducible)
// @Param  validation_not  query  []string  false  "validation: none of (comma list)"  collectionFormat(csv)  Enums(reproducible, not_reproducible)
// @Param  state  query  string  false  "state equals"  Enums(open, fixed, dispositioned, closed, all)
// @Param  source  query  []string  false  "source: any of (comma list)"  collectionFormat(csv)  Enums(sast, dast, sca, secret, iac, container, cspm, easm, va, rasp, waf, siem, manual, pentest, bug_bounty, red_team, audit, incident, external, threat_intel, vendor, sarif, sca_tool)
// @Param  source_not  query  []string  false  "source: none of (comma list)"  collectionFormat(csv)  Enums(sast, dast, sca, secret, iac, container, cspm, easm, va, rasp, waf, siem, manual, pentest, bug_bounty, red_team, audit, incident, external, threat_intel, vendor, sarif, sca_tool)
// @Param  sla_status  query  []string  false  "sla status: any of (comma list)"  collectionFormat(csv)  Enums(on_track, warning, overdue, exceeded, not_applicable)
// @Param  sla_status_not  query  []string  false  "sla status: none of (comma list)"  collectionFormat(csv)  Enums(on_track, warning, overdue, exceeded, not_applicable)
// @Param  priority_class  query  []string  false  "priority class: any of (comma list)"  collectionFormat(csv)  Enums(P0, P1, P2, P3)
// @Param  priority_class_not  query  []string  false  "priority class: none of (comma list)"  collectionFormat(csv)  Enums(P0, P1, P2, P3)
// @Param  cve_id  query  []string  false  "cve id: any of (comma list)"  collectionFormat(csv)
// @Param  cve_id_null  query  boolean  false  "cve id is unset (true) or set (false)"
// @Param  cve_id_not  query  []string  false  "cve id: none of (comma list)"  collectionFormat(csv)
// @Param  family  query  []string  false  "family: any of (comma list)"  collectionFormat(csv)
// @Param  family_not  query  []string  false  "family: none of (comma list)"  collectionFormat(csv)
// @Param  finding_type  query  []string  false  "finding type: any of (comma list)"  collectionFormat(csv)  Enums(vulnerability, secret, misconfiguration, compliance, web3, license)
// @Param  finding_type_not  query  []string  false  "finding type: none of (comma list)"  collectionFormat(csv)  Enums(vulnerability, secret, misconfiguration, compliance, web3, license)
// @Param  practice  query  []string  false  "practice: any of (comma list)"  collectionFormat(csv)  Enums(aspm, infra, external, cloud, compliance, offensive, identity, runtime, other)
// @Param  practice_not  query  []string  false  "practice: none of (comma list)"  collectionFormat(csv)  Enums(aspm, infra, external, cloud, compliance, offensive, identity, runtime, other)
// @Param  verification_state  query  []string  false  "verification state: any of (comma list)"  collectionFormat(csv)  Enums(unchecked, held, verified, not_reproduced)
// @Param  verification_state_not  query  []string  false  "verification state: none of (comma list)"  collectionFormat(csv)  Enums(unchecked, held, verified, not_reproduced)
// @Param  compliance_result  query  []string  false  "compliance result: any of (comma list)"  collectionFormat(csv)  Enums(pass, fail, manual, not_applicable, error, unknown)
// @Param  compliance_result_not  query  []string  false  "compliance result: none of (comma list)"  collectionFormat(csv)  Enums(pass, fail, manual, not_applicable, error, unknown)
// @Param  compliance_level  query  []integer  false  "compliance level: any of (comma list)"  collectionFormat(csv)
// @Param  compliance_level_null  query  boolean  false  "compliance level is unset (true) or set (false)"
// @Param  compliance_level_not  query  []integer  false  "compliance level: none of (comma list)"  collectionFormat(csv)
// @Param  compliance_level_gte  query  integer  false  "compliance level at least"
// @Param  compliance_level_lte  query  integer  false  "compliance level at most"
// @Param  is_in_kev  query  boolean  false  "is in kev equals"
// @Param  kev_ransomware  query  boolean  false  "kev ransomware equals"
// @Param  kev_past_due  query  boolean  false  "kev past due equals"
// @Param  is_reachable  query  boolean  false  "is reachable equals"
// @Param  epss_score_gte  query  number  false  "epss score at least"
// @Param  epss_score_lte  query  number  false  "epss score at most"
// @Param  epss_score_gt  query  number  false  "epss score greater than"
// @Param  epss_score_lt  query  number  false  "epss score less than"
// @Param  tool_name  query  []string  false  "tool name: any of (comma list)"  collectionFormat(csv)
// @Param  tool_name_not  query  []string  false  "tool name: none of (comma list)"  collectionFormat(csv)
// @Param  rule_id  query  []string  false  "rule id: any of (comma list)"  collectionFormat(csv)
// @Param  rule_id_not  query  []string  false  "rule id: none of (comma list)"  collectionFormat(csv)
// @Param  scan_id  query  []string  false  "scan id: any of (comma list)"  collectionFormat(csv)
// @Param  scan_id_not  query  []string  false  "scan id: none of (comma list)"  collectionFormat(csv)
// @Param  seen_by_sensor_id  query  []string  false  "seen by sensor id: any of (comma list)"  collectionFormat(csv)
// @Param  seen_by_scan_id  query  []string  false  "seen by scan id: any of (comma list)"  collectionFormat(csv)
// @Param  seen_in_run_id  query  []string  false  "seen in run id: any of (comma list)"  collectionFormat(csv)
// @Param  notification_group_id  query  []string  false  "notification group id: any of (comma list)"  collectionFormat(csv)
// @Param  p0_by_scoring_change  query  []integer  false  "p0 by scoring change: any of (comma list)"  collectionFormat(csv)
// @Param  seen_by_tool  query  []string  false  "seen by tool: any of (comma list)"  collectionFormat(csv)
// @Param  seen_by_channel  query  []string  false  "seen by channel: any of (comma list)"  collectionFormat(csv)  Enums(scan, task, sensor, upload, ci, connector, platform, unknown)
// @Param  seen_from_outside  query  boolean  false  "seen from outside equals"
// @Param  retired_source_only  query  boolean  false  "retired source only equals"
// @Param  file_path  query  string  false  "file path contains"
// @Param  file_path_contains  query  string  false  "file path contains"
// @Param  description  query  string  false  "description contains"
// @Param  description_contains  query  string  false  "description contains"
// @Param  asset_tag  query  []string  false  "asset tag: any of (comma list)"  collectionFormat(csv)
// @Param  asset_tag_not  query  []string  false  "asset tag: none of (comma list)"  collectionFormat(csv)
// @Param  asset_type  query  []string  false  "asset type: any of (comma list)"  collectionFormat(csv)  Enums(domain, subdomain, ip_address, certificate, service, application, host, cloud_account, container, kubernetes, repository, identity, database, storage, network, unclassified)
// @Param  asset_type_not  query  []string  false  "asset type: none of (comma list)"  collectionFormat(csv)  Enums(domain, subdomain, ip_address, certificate, service, application, host, cloud_account, container, kubernetes, repository, identity, database, storage, network, unclassified)
// @Param  asset_domain  query  []string  false  "asset domain (example.com: the name and every asset under it; *.example.com: only under it): any of (comma list)"  collectionFormat(csv)
// @Param  asset_domain_not  query  []string  false  "asset domain (example.com: the name and every asset under it; *.example.com: only under it): none of (comma list)"  collectionFormat(csv)
// @Param  asset_name  query  []string  false  "asset name pattern (* any characters, ? one; at most 3 wildcards): any of (comma list)"  collectionFormat(csv)
// @Param  asset_name_not  query  []string  false  "asset name pattern (* any characters, ? one; at most 3 wildcards): none of (comma list)"  collectionFormat(csv)
// @Param  asset_ip  query  []string  false  "asset IP address or CIDR range (10.0.0.0/8): any of (comma list)"  collectionFormat(csv)
// @Param  asset_group_id  query  []string  false  "asset group id: any of (comma list)"  collectionFormat(csv)
// @Param  related_to  query  string  false  "related to equals"  Enums(me, my_team)
// @Param  cvss_score_gte  query  number  false  "cvss score at least"
// @Param  cvss_score_lte  query  number  false  "cvss score at most"
// @Param  cvss_score_gt  query  number  false  "cvss score greater than"
// @Param  cvss_score_lt  query  number  false  "cvss score less than"
// @Param  first_detected_at_gte  query  string  false  "first detected at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  first_detected_at_lte  query  string  false  "first detected at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  first_detected_at_gt  query  string  false  "first detected at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  first_detected_at_lt  query  string  false  "first detected at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_gte  query  string  false  "sla deadline at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_lte  query  string  false  "sla deadline at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_gt  query  string  false  "sla deadline greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  sla_deadline_lt  query  string  false  "sla deadline less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_gte  query  string  false  "last seen at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_lte  query  string  false  "last seen at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_gt  query  string  false  "last seen at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_seen_at_lt  query  string  false  "last seen at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_gte  query  string  false  "resolved at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_lte  query  string  false  "resolved at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_gt  query  string  false  "resolved at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_at_lt  query  string  false  "resolved at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  resolved_by_null  query  boolean  false  "resolved by is unset (true) or set (false)"
// @Param  last_reopened_at_gte  query  string  false  "last reopened at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_reopened_at_lte  query  string  false  "last reopened at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_reopened_at_gt  query  string  false  "last reopened at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  last_reopened_at_lt  query  string  false  "last reopened at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  network_port  query  []integer  false  "network port: any of (comma list)"  collectionFormat(csv)
// @Param  network_port_not  query  []integer  false  "network port: none of (comma list)"  collectionFormat(csv)
// @Param  network_port_gte  query  integer  false  "network port at least"
// @Param  network_port_lte  query  integer  false  "network port at most"
// @Param  network_transport  query  []string  false  "network transport: any of (comma list)"  collectionFormat(csv)  Enums(tcp, udp, sctp)
// @Param  network_transport_not  query  []string  false  "network transport: none of (comma list)"  collectionFormat(csv)  Enums(tcp, udp, sctp)
// @Param  network_service  query  []string  false  "network service: any of (comma list)"  collectionFormat(csv)
// @Param  network_service_not  query  []string  false  "network service: none of (comma list)"  collectionFormat(csv)
// @Param  assigned_to  query  []string  false  "assigned to: any of (comma list)"  collectionFormat(csv)
// @Param  assigned_to_null  query  boolean  false  "assigned to is unset (true) or set (false)"
// @Param  assigned_to_not  query  []string  false  "assigned to: none of (comma list)"  collectionFormat(csv)
// @Param  asset_criticality  query  []string  false  "asset criticality: any of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, none)
// @Param  asset_criticality_not  query  []string  false  "asset criticality: none of (comma list)"  collectionFormat(csv)  Enums(critical, high, medium, low, none)
// @Param  asset_crown_jewel  query  boolean  false  "asset crown jewel equals"
// @Param  asset_owner_id  query  []string  false  "asset owner id: any of (comma list)"  collectionFormat(csv)
// @Param  asset_owner_id_null  query  boolean  false  "asset owner id is unset (true) or set (false)"
// @Param  no_owner  query  boolean  false  "no owner equals"
// @Param  exploit_available  query  boolean  false  "exploit available equals"
// @Param  pending_approval  query  boolean  false  "pending approval equals"
// @Param  pending_severity_change  query  boolean  false  "pending severity change equals"
// @Param  turn  query  []string  false  "turn: any of (comma list)"  collectionFormat(csv)  Enums(check, fix, approver, platform)
// @Param  reviewer  query  string  false  "reviewer equals"  Enums(me, nobody)
// @Param  reviewer_id  query  []string  false  "reviewer id: any of (comma list)"  collectionFormat(csv)
// @Param  triaged_by  query  string  false  "triaged by equals"  Enums(me)
// @Param  triaged_by_id  query  []string  false  "triaged by id: any of (comma list)"  collectionFormat(csv)
// @Param  decided_alone  query  boolean  false  "decided alone equals"
// @Param  ai_checked  query  boolean  false  "ai checked equals"
// @Param  takes_ai_result  query  boolean  false  "takes ai result equals"
// @Param  ai_result  query  []string  false  "ai result: any of (comma list)"  collectionFormat(csv)  Enums(real, false_positive, duplicate, needs_person, not_enough_data, fix_holds, fix_fails)
// @Param  via  query  string  false  "AI agent (any: any AI agent; a label id: that AI agent or API key) equals"
// @Param  acceptance_expires_at_gte  query  string  false  "acceptance expires at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  acceptance_expires_at_lte  query  string  false  "acceptance expires at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  acceptance_expires_at_gt  query  string  false  "acceptance expires at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  acceptance_expires_at_lt  query  string  false  "acceptance expires at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_gte  query  string  false  "created at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_lte  query  string  false  "created at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_gt  query  string  false  "created at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  created_at_lt  query  string  false  "created at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_gte  query  string  false  "updated at at least (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_lte  query  string  false  "updated at at most (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_gt  query  string  false  "updated at greater than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// @Param  updated_at_lt  query  string  false  "updated at less than (RFC 3339, YYYY-MM-DD, -P30D ago or P30D ahead)"
// end filterspec-params
// @Param        q      query  string  false  "Matches title, file path, rule id, CVE id (exact) and asset name"
// @Success      200  {object}  map[string]interface{}
// @Failure      400  {object}  map[string]interface{}  "INVALID_FILTER"
// @Failure      503  {object}  apierror.Response  "QUERY_TIMEOUT: the read ran out of time; narrow the filters"
// @Router       /findings/related-cves/{cveId} [get]
func (h *FindingActionsHandler) GetRelatedCVEs(w http.ResponseWriter, r *http.Request) {
	cveID := cveParam(chi.URLParam(r, "cveId"))
	if cveID == "" {
		apierror.BadRequest("cveId is required").WriteJSON(w)
		return
	}
	route := h.findingGroupsRoute()
	route.Name = "GET /findings/related-cves"
	route.Options.Extra = nil
	q := r.URL.Query()
	if !rewriteBranchStatus(w, q) {
		return
	}
	spec, ok := route.ParseValues(w, r, q)
	if !ok {
		return
	}
	result, err := h.service.GetRelatedCVEsBySpec(r.Context(), filterCaller(r), cveID, spec)
	if err != nil {
		if _, isFilter := filterspec.AsError(err); isFilter {
			filterquery.WriteError(w, err)
			return
		}
		h.handleError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, map[string]any{
		"source_cve":   cveID,
		"related_cves": result,
	})
}

// --- Fix Applied ---

// FixAppliedRequest is the request body for POST /api/v1/findings/actions/fix-applied
type FixAppliedRequest struct {
	Filter             FindingFilterRequest `json:"filter"`
	IncludeRelatedCVEs bool                 `json:"include_related_cves"`
	Note               string               `json:"note" validate:"max=5000"`
	Reference          string               `json:"reference" validate:"max=1000"`
}

// FindingFilterRequest is the filter in request body.
type FindingFilterRequest struct {
	CVEIDs    []string `json:"cve_ids" validate:"max=100,dive,max=255"`
	AssetTags []string `json:"asset_tags" validate:"max=100,dive,max=255"`
	AssetIDs  []string `json:"asset_ids" validate:"max=100,dive,uuid"`
}

// FixApplied handles POST /api/v1/findings/actions/fix-applied
func (h *FindingActionsHandler) FixApplied(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetLocalUserID(r.Context())

	var req FixAppliedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	// Validate input bounds
	if len(req.Filter.CVEIDs) > 100 {
		apierror.BadRequest("Maximum 100 CVE IDs allowed").WriteJSON(w)
		return
	}
	if len(req.Filter.AssetTags) > 100 {
		apierror.BadRequest("Maximum 100 asset tags allowed").WriteJSON(w)
		return
	}
	if len(req.Filter.AssetIDs) > 100 {
		apierror.BadRequest("Maximum 100 asset IDs allowed").WriteJSON(w)
		return
	}
	if len(req.Note) > 5000 {
		apierror.BadRequest("Note must be at most 5000 characters").WriteJSON(w)
		return
	}

	// Require a scoping filter. Without this guard an empty filter would match
	// every in_progress finding (bounded only by the 1000 cap) — the same
	// "ids or filter required" guard Verify/RejectFix use, adapted to this
	// filter-only action. This also turns the previously-dropped asset_ids
	// path (UI's asset-grouped "mark fixed") from a dangerous broad match into
	// a properly scoped one via WithAssetID below.
	if len(req.Filter.CVEIDs) == 0 && len(req.Filter.AssetTags) == 0 && len(req.Filter.AssetIDs) == 0 {
		apierror.BadRequest("filter (cve_ids, asset_tags, or asset_ids) is required").WriteJSON(w)
		return
	}

	filter := vulnerability.NewFindingFilter()
	if len(req.Filter.CVEIDs) > 0 {
		filter = filter.WithCVEIDs(req.Filter.CVEIDs)
	}
	if len(req.Filter.AssetTags) > 0 {
		filter = filter.WithAssetTags(req.Filter.AssetTags)
	}
	// The domain filter scopes to a single asset; the UI's asset-grouped action
	// sends exactly one asset_id. Use the first if provided.
	if len(req.Filter.AssetIDs) > 0 {
		assetID, err := shared.IDFromString(req.Filter.AssetIDs[0])
		if err != nil {
			apierror.BadRequest("Invalid asset_id").WriteJSON(w)
			return
		}
		filter = filter.WithAssetID(assetID)
	}

	input := finding.BulkFixAppliedInput{
		Filter:             filter,
		IncludeRelatedCVEs: req.IncludeRelatedCVEs,
		Note:               req.Note,
		Reference:          req.Reference,
	}

	result, err := h.service.BulkFixApplied(r.Context(), tenantID, userID.String(), input)
	if err != nil {
		h.handleError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, result)
}

// --- Verify (by IDs or by filter) ---

// VerifyRequest supports both finding_ids and filter. At least one must be provided.
type VerifyRequest struct {
	FindingIDs []string              `json:"finding_ids" validate:"max=100,dive,uuid"` // verify specific findings
	Filter     *FindingFilterRequest `json:"filter"`                                   // verify all matching filter
	Note       string                `json:"note" validate:"max=5000"`
}

// Verify handles POST /api/v1/findings/actions/verify
func (h *FindingActionsHandler) Verify(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetLocalUserID(r.Context())

	var req VerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	// Validate input bounds
	if len(req.FindingIDs) > 100 {
		apierror.BadRequest("Maximum 100 finding IDs allowed").WriteJSON(w)
		return
	}
	if len(req.Note) > 5000 {
		apierror.BadRequest("Note must be at most 5000 characters").WriteJSON(w)
		return
	}
	if req.Filter != nil && (len(req.Filter.CVEIDs) > 100 || len(req.Filter.AssetTags) > 100) {
		apierror.BadRequest("Maximum 100 filter items allowed").WriteJSON(w)
		return
	}

	// By filter (Pending Review tab uses this)
	if req.Filter != nil && (len(req.Filter.CVEIDs) > 0 || len(req.Filter.AssetTags) > 0) {
		filter := vulnerability.NewFindingFilter()
		if len(req.Filter.CVEIDs) > 0 {
			filter = filter.WithCVEIDs(req.Filter.CVEIDs)
		}
		if len(req.Filter.AssetTags) > 0 {
			filter = filter.WithAssetTags(req.Filter.AssetTags)
		}
		result, err := h.service.BulkVerifyByFilter(r.Context(), tenantID, userID.String(), finding.VerifyByFilterInput{
			Filter: filter, Note: req.Note,
		})
		if err != nil {
			h.handleError(w, err)
			return
		}
		h.writeJSON(w, http.StatusOK, newFixDecisionResponse(result))
		return
	}

	// By IDs
	if len(req.FindingIDs) == 0 {
		apierror.BadRequest("finding_ids or filter is required").WriteJSON(w)
		return
	}

	result, err := h.service.BulkVerify(r.Context(), tenantID, userID.String(), req.FindingIDs, req.Note)
	if err != nil {
		h.handleError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, newFixDecisionResponse(result))
}

// FixDecisionResponse is the outcome of verifying or rejecting claimed fixes
// (POST /findings/actions/verify and /reject-fix, by ids or by filter). The
// call answers 200 when some or all findings were refused: updated says how
// many moved, and every finding left alone is a row with a registered
// refusal code (finding.RefusalCodes), never the error text.
type FixDecisionResponse struct {
	Updated int `json:"updated"`
	Refused int `json:"refused"`
	// Reasons counts the refused findings per refusal code.
	Reasons map[string]int   `json:"reasons"`
	Rows    []FixDecisionRow `json:"rows"`
}

// FixDecisionRow is one finding a verifier's decision left alone, and why.
type FixDecisionRow struct {
	FindingID string `json:"finding_id"`
	Code      string `json:"code"`
}

func newFixDecisionResponse(res *finding.BulkUpdateResult) FixDecisionResponse {
	out := FixDecisionResponse{Reasons: map[string]int{}, Rows: []FixDecisionRow{}}
	if res == nil {
		return out
	}
	out.Updated = res.Updated
	for _, r := range res.Rows {
		code := r.Code
		if code == "" {
			code = finding.RefusalNotAllowed
		}
		out.Refused++
		out.Reasons[code]++
		out.Rows = append(out.Rows, FixDecisionRow{FindingID: r.FindingID, Code: code})
	}
	return out
}

// --- Reject Fix (by IDs or by filter) ---

// RejectFixRequest supports both finding_ids and filter.
type RejectFixRequest struct {
	FindingIDs []string              `json:"finding_ids" validate:"max=100"`
	Filter     *FindingFilterRequest `json:"filter"`
	Reason     string                `json:"reason" validate:"max=5000"`
}

// RejectFix handles POST /api/v1/findings/actions/reject-fix
func (h *FindingActionsHandler) RejectFix(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetLocalUserID(r.Context())

	var req RejectFixRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	// Validate input bounds
	if len(req.FindingIDs) > 100 {
		apierror.BadRequest("Maximum 100 finding IDs allowed").WriteJSON(w)
		return
	}
	if len(req.Reason) > 5000 {
		apierror.BadRequest("Reason must be at most 5000 characters").WriteJSON(w)
		return
	}
	if req.Filter != nil && (len(req.Filter.CVEIDs) > 100 || len(req.Filter.AssetTags) > 100) {
		apierror.BadRequest("Maximum 100 filter items allowed").WriteJSON(w)
		return
	}

	// By filter
	if req.Filter != nil && (len(req.Filter.CVEIDs) > 0 || len(req.Filter.AssetTags) > 0) {
		filter := vulnerability.NewFindingFilter()
		if len(req.Filter.CVEIDs) > 0 {
			filter = filter.WithCVEIDs(req.Filter.CVEIDs)
		}
		if len(req.Filter.AssetTags) > 0 {
			filter = filter.WithAssetTags(req.Filter.AssetTags)
		}
		result, err := h.service.BulkRejectByFilter(r.Context(), tenantID, userID.String(), finding.RejectByFilterInput{
			Filter: filter, Reason: req.Reason,
		})
		if err != nil {
			h.handleError(w, err)
			return
		}
		h.writeJSON(w, http.StatusOK, newFixDecisionResponse(result))
		return
	}

	// By IDs
	if len(req.FindingIDs) == 0 {
		apierror.BadRequest("finding_ids or filter is required").WriteJSON(w)
		return
	}

	result, err := h.service.BulkRejectFix(r.Context(), tenantID, userID.String(), req.FindingIDs, req.Reason)
	if err != nil {
		h.handleError(w, err)
		return
	}
	h.writeJSON(w, http.StatusOK, newFixDecisionResponse(result))
}

// RequestValidation handles POST /api/v1/findings/{id}/validate
// It dispatches a CTEM Stage-4 validation job (safe-check re-check) for the
// finding. The job runs on a sensor; the outcome is applied to the finding
// asynchronously when the sensor completes the command.
func (h *FindingActionsHandler) RequestValidation(w http.ResponseWriter, r *http.Request) {
	if h.validationRunner == nil {
		apierror.InternalServerError("validation is not configured").WriteJSON(w)
		return
	}

	tenantID := middleware.MustGetTenantID(r.Context())
	findingID := chi.URLParam(r, "id")
	if findingID == "" {
		apierror.BadRequest("finding id is required").WriteJSON(w)
		return
	}

	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		apierror.BadRequest("invalid tenant").WriteJSON(w)
		return
	}
	fid, err := shared.IDFromString(findingID)
	if err != nil {
		apierror.BadRequest("invalid finding id").WriteJSON(w)
		return
	}

	ctx := validation.WithRequester(r.Context(), middleware.GetUserID(r.Context()))
	cmdID, err := h.validationRunner.ValidateNow(ctx, tid, fid)
	if err != nil {
		h.handleError(w, err)
		return
	}

	h.writeJSON(w, http.StatusAccepted, map[string]any{
		"finding_id": findingID,
		"command_id": cmdID.String(),
		"status":     "queued",
	})
}

// --- Auto-Assign ---

// AssignToOwnersRequest is the request body for POST /api/v1/findings/actions/assign-to-owners
type AssignToOwnersRequest struct {
	Filter FindingFilterRequest `json:"filter"`
}

// AssignToOwners handles POST /api/v1/findings/actions/assign-to-owners
func (h *FindingActionsHandler) AssignToOwners(w http.ResponseWriter, r *http.Request) {
	tenantID := middleware.MustGetTenantID(r.Context())
	userID := middleware.GetLocalUserID(r.Context())

	var req AssignToOwnersRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}

	filter := vulnerability.NewFindingFilter()
	if len(req.Filter.CVEIDs) > 0 {
		filter = filter.WithCVEIDs(req.Filter.CVEIDs)
	}
	if len(req.Filter.AssetTags) > 0 {
		filter = filter.WithAssetTags(req.Filter.AssetTags)
	}

	result, err := h.service.AutoAssignToOwners(r.Context(), tenantID, userID.String(), filter)
	if err != nil {
		h.handleError(w, err)
		return
	}

	h.writeJSON(w, http.StatusOK, result)
}

// --- Helpers ---

func (h *FindingActionsHandler) handleError(w http.ResponseWriter, err error) {
	var soon *retestapp.TooSoonError
	var busy *retestapp.AssetBusyError
	switch {
	case errors.As(err, &soon):
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(time.Until(soon.RetryAt).Seconds()))))
		apierror.FromCode(apierror.CodeRecheckTooSoon).
			WithParams(apierror.Params{"time": soon.RetryAt.UTC().Format("15:04 UTC")}).WriteJSON(w)
		return
	case errors.As(err, &busy):
		apierror.FromCode(apierror.CodeRecheckAssetBusy).WriteJSON(w)
		return
	case errors.Is(err, shared.ErrQueryTimeout):
		// Counted and logged by the repository (by read name, no values).
		apierror.QueryTimeout("The findings query took too long; narrow the search or the filters").WriteJSON(w)
		return
	case errors.Is(err, shared.ErrValidation):
		apierror.BadRequest(err.Error()).WriteJSON(w)
		return
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Finding").WriteJSON(w)
		return
	case errors.Is(err, shared.ErrConflict):
		apierror.Conflict(err.Error()).WriteJSON(w)
		return
	}
	h.logger.Error("finding lifecycle error", "error", err)
	apierror.InternalServerError("Internal server error").WriteJSON(w)
}

func (h *FindingActionsHandler) writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
