package jira

import (
	"fmt"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketsync"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// MappingConfig holds the configurable severity/status mappings for a ticketing
// integration. The zero value is not useful; build one with DefaultMappingConfig
// (today's hardcoded behaviour) and optionally overlay per-integration overrides
// with ParseMappingConfig.
//
// It is loaded from the integration record's JSONB config under the "ticketing"
// key; see ParseMappingConfig. When a tenant has no overrides, the defaults
// preserve the platform's original behaviour exactly.
type MappingConfig struct {
	// SeverityToPriority maps a finding severity (lower-case) to a Jira priority
	// name, e.g. "critical" -> "Highest".
	SeverityToPriority map[string]string

	// StatusInbound maps a Jira status name (lower-case) to a finding status,
	// e.g. "done" -> "fix_applied". Used by the inbound webhook.
	StatusInbound map[string]vulnerability.FindingStatus

	// StatusOutbound maps a finding status (lower-case) to a target Jira status
	// NAME, e.g. "resolved" -> "Done". Used by outbound status sync (RFC-006
	// Phase 3) to transition the linked issue. A finding status absent from this
	// map produces no push. Defaults use Jira's stock workflow names; customers
	// with custom workflows override via config.ticketing.status_outbound.
	StatusOutbound map[string]string

	// Switches say what the connection writes to its existing tickets, set by
	// the resolver from their own store (not read from the ticketing config).
	// All off until a person turns them on, so connecting a tracker never
	// starts writing back by itself.
	Switches ticketsync.Settings
	// SwitchesErr: the switches could not be read. A write to an existing
	// ticket returns it and is retried; creating a ticket and inbound changes
	// do not depend on them.
	SwitchesErr error

	// DefaultPriority is returned when a severity has no explicit mapping.
	DefaultPriority string

	// IssueTypes is the issue type of each kind of issue OpenCTEM creates
	// (IssueKindFinding, IssueKindTask, IssueKindEpic), chosen from the issue
	// types of DefaultProjectKey. Loaded from config.ticketing.issue_types; a
	// kind without an entry uses its stock type (IssueTypeFor).
	IssueTypes map[string]IssueTypeChoice

	// DefaultProjectKey is the Jira project a finding's ticket lands in when the
	// caller does not specify one (the per-tenant "where do tickets go" setting,
	// chosen once in the integration's ticketing config). Empty = none, in which
	// case the caller MUST pass a project key explicitly. Loaded from
	// config.ticketing.project_key.
	DefaultProjectKey string

	// Routing selects a destination project (and optionally issue type) by
	// matching attributes of the finding and its asset — e.g. route the Payments
	// team's critical findings to the PAY project. Rules are evaluated in order;
	// the first match wins. Falls through to DefaultProjectKey when nothing
	// matches. Loaded from config.ticketing.routing.
	Routing []RoutingRule

	// SiteURL is the integration's base URL, set by the resolver (not read
	// from the ticketing config). Inbound deliveries build the browse URL of
	// an issue from it, never from the payload.
	SiteURL string
}

// RoutingRule maps findings matching ALL of its (non-empty) conditions to a
// destination project. Within a condition the values are OR'd; across
// conditions they are AND'd; an empty condition is a wildcard. This is how
// "each Jira project = a team/business unit" is expressed without making a
// project an asset.
type RoutingRule struct {
	// Match conditions (lower-cased, case-insensitive). Empty slice = any.
	Severity    []string // finding severity: critical/high/medium/low/info
	Tag         []string // finding tags (any overlap matches)
	Scope       []string // asset scope: external/internal/cloud/partner/vendor/shadow
	Criticality []string // asset criticality: critical/high/medium/low/none
	AssetGroup  []string // asset group name/slug (any overlap matches)

	// Target.
	ProjectKey string // destination project (required for a usable rule)
	IssueType  string // optional issue-type override for this route
}

// DefaultMappingConfig returns the mapping that reproduces the platform's
// original hardcoded behaviour. Customers with non-default Jira workflows
// overlay overrides via ParseMappingConfig.
func DefaultMappingConfig() MappingConfig {
	return MappingConfig{
		SeverityToPriority: map[string]string{
			"critical": "Highest",
			"high":     "High",
			"medium":   "Medium",
			"low":      "Low",
			// Informational findings carry no remediation obligation, so a
			// ticket raised for one lands at the bottom of the backlog.
			"info": "Lowest",
			"none": "Lowest",
		},
		// INBOUND (Jira status name → finding status). Lower-cased keys.
		//
		// Only FindingStatus.IsTicketInboundTarget values (confirmed,
		// in_progress, fix_applied) may appear here or in a tenant overlay.
		// Two domain rules shape this map and are intentional, not omissions:
		//   1. false_positive / accepted REQUIRE APPROVAL (RequiresApproval) — a
		//      webhook has no approving actor, so Jira "Won't Do"/"Rejected" is
		//      deliberately NOT auto-applied (it would be rejected by the domain
		//      anyway). The sync layer comments instead (RFC-006 Phase 3c).
		//   2. resolved REQUIRES VERIFY PERMISSION — a webhook can't grant it, so
		//      every Jira "done"-like status maps to fix_applied (NOT resolved);
		//      the post-fix rescan hook then verifies and promotes to resolved.
		StatusInbound: map[string]vulnerability.FindingStatus{
			// Working states → in_progress
			"in progress":    vulnerability.FindingStatusInProgress,
			"in review":      vulnerability.FindingStatusInProgress,
			"in development": vulnerability.FindingStatusInProgress,
			"reviewing":      vulnerability.FindingStatusInProgress,
			// Fixed-claim states → fix_applied (verification still pending)
			"done":      vulnerability.FindingStatusFixApplied,
			"resolved":  vulnerability.FindingStatusFixApplied,
			"closed":    vulnerability.FindingStatusFixApplied,
			"completed": vulnerability.FindingStatusFixApplied,
			"fixed":     vulnerability.FindingStatusFixApplied,
			"verified":  vulnerability.FindingStatusFixApplied,
			// Not-started / backlog / reopen → confirmed. "open" is Jira's classic
			// initial status (unstarted) — it maps to confirmed, NOT in_progress.
			"open":     vulnerability.FindingStatusConfirmed,
			"to do":    vulnerability.FindingStatusConfirmed,
			"backlog":  vulnerability.FindingStatusConfirmed,
			"selected": vulnerability.FindingStatusConfirmed,
			"reopened": vulnerability.FindingStatusConfirmed,
			// "duplicate" is NOT mapped: marking a duplicate closes the finding
			// and is a triage decision that names the surviving finding
			// (POST /findings/{id}/duplicates, findings:triage), which a
			// webhook cannot make.
		},
		// OUTBOUND (finding status → Jira status NAME). Stock Jira workflow names
		// ("To Do" / "In Progress" / "Done") so it works out-of-box for default
		// projects; custom workflows override via config.ticketing.status_outbound.
		//
		// LOSSY BY NATURE: OpenCTEM has a richer lifecycle than Jira's 3 stock
		// statuses, so several finding states fold onto "Done" / "In Progress".
		// Deliberately UNMAPPED here (→ no auto-push; sync comments instead):
		//   - false_positive / accepted — no stock Jira status;
		//     customers map these to their "Won't Do"/"Acknowledged" resolution.
		//   - draft / in_review — internal pentest states, hidden pre-publication.
		//   - duplicate — usually linked, not a board move.
		StatusOutbound: map[string]string{
			"new":         "To Do",
			"confirmed":   "To Do",
			"in_progress": "In Progress",
			"fix_applied": "Done",
			"resolved":    "Done",
		},
		DefaultPriority: "Medium",
		IssueTypes:      map[string]IssueTypeChoice{},
	}
}

// PriorityForSeverity returns the Jira priority for a finding severity,
// falling back to DefaultPriority when unmapped.
func (m MappingConfig) PriorityForSeverity(severity string) string {
	if p, ok := m.SeverityToPriority[strings.ToLower(strings.TrimSpace(severity))]; ok && p != "" {
		return p
	}
	if m.DefaultPriority != "" {
		return m.DefaultPriority
	}
	return "Medium"
}

// priorityByClass is the Jira priority a priority class (P0 to P3) is sent as
// by the built-in ticket. A class says how soon to act, which is what Jira's
// Priority means; severity says how bad the weakness is.
//
//nolint:gochecknoglobals // static table
var priorityByClass = map[string]string{"P0": "Highest", "P1": "High", "P2": "Medium", "P3": "Low"}

// PriorityForFinding returns the Jira priority of a new ticket: the finding's
// priority class on the default table, the severity table when the finding has
// no class yet or when the organization edited the table (the values it
// chose stay). The ticket carries it from creation.
func (m MappingConfig) PriorityForFinding(severity, class string) string {
	if p, ok := priorityByClass[strings.ToUpper(strings.TrimSpace(class))]; ok && !m.severityTableEdited() {
		return p
	}
	return m.PriorityForSeverity(severity)
}

// severityTableEdited reports whether the severity table or the default
// priority differs from the platform's own values. A stored table equal to the
// defaults counts as not edited.
func (m MappingConfig) severityTableEdited() bool {
	d := DefaultMappingConfig()
	if len(m.SeverityToPriority) != len(d.SeverityToPriority) || m.DefaultPriority != d.DefaultPriority {
		return true
	}
	for k, v := range d.SeverityToPriority {
		if m.SeverityToPriority[k] != v {
			return true
		}
	}
	return false
}

// FindingStatusForJira maps a Jira status name to a finding status. Returns
// (status, true) when a mapping exists and resolves to a valid finding status,
// (_, false) otherwise (the inbound webhook then ignores the transition).
func (m MappingConfig) FindingStatusForJira(jiraStatus string) (vulnerability.FindingStatus, bool) {
	s, ok := m.StatusInbound[strings.ToLower(strings.TrimSpace(jiraStatus))]
	if !ok {
		return "", false
	}
	// Defend against invalid override values reaching the domain, and never
	// let a ticket close a finding (see IsTicketInboundTarget).
	if _, err := vulnerability.ParseFindingStatus(string(s)); err != nil || !s.IsTicketInboundTarget() {
		return "", false
	}
	return s, true
}

// JiraStatusForFinding maps a finding status to the target Jira status NAME for
// outbound sync. Returns (name, true) when a mapping exists; (_, false) when the
// finding status should not move the issue.
func (m MappingConfig) JiraStatusForFinding(findingStatus string) (string, bool) {
	s, ok := m.StatusOutbound[strings.ToLower(strings.TrimSpace(findingStatus))]
	if !ok || s == "" {
		return "", false
	}
	return s, true
}

// ValidateTicketingConfig checks the parts of an integration's
// config["ticketing"] a person can get wrong in a way that weakens a control.
// The issue_types entries must be well formed, and every status_inbound
// target must be a valid finding status that a ticket may set
// (IsTicketInboundTarget). A Jira "Done" mapped to resolved,
// or "Won't Do" to false_positive / accepted, would close findings with no
// findings:verify holder and no approval, so the save is refused (ErrValidation).
func ValidateTicketingConfig(config map[string]any) error {
	section, ok := config["ticketing"].(map[string]any)
	if !ok {
		return nil
	}
	if err := validateIssueTypes(section); err != nil {
		return err
	}
	raw, ok := section["status_inbound"]
	if !ok || raw == nil {
		return nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: ticketing.status_inbound must be an object of Jira status to finding status", shared.ErrValidation)
	}
	for jiraStatus, target := range m {
		t, ok := target.(string)
		if !ok {
			return fmt.Errorf("%w: ticketing.status_inbound[%q] must be a string", shared.ErrValidation, jiraStatus)
		}
		fs, err := vulnerability.ParseFindingStatus(t)
		if err != nil {
			return fmt.Errorf("%w: ticketing.status_inbound[%q]: %q is not a finding status", shared.ErrValidation, jiraStatus, t)
		}
		if !fs.IsTicketInboundTarget() {
			return fmt.Errorf("%w: ticketing.status_inbound[%q] = %q: a ticket may only set confirmed, in_progress or fix_applied; resolving needs findings:verify and false_positive / accepted need an approval", shared.ErrValidation, jiraStatus, t)
		}
	}
	return nil
}

// CheckSyncSwitchMoved refuses a config that would change the earlier
// sync_enabled setting: the switches of a connection are stored on their own
// and that key is no longer read, so accepting it would do nothing without a
// word. A config that carries the stored value unchanged is fine.
func CheckSyncSwitchMoved(before, after map[string]any) error {
	read := func(config map[string]any) (on, ok bool) {
		section, _ := config["ticketing"].(map[string]any)
		on, ok = section["sync_enabled"].(bool)
		return on, ok
	}
	want, named := read(after)
	if was, _ := read(before); !named || want == was {
		return nil
	}
	return fmt.Errorf("%w: ticketing.sync_enabled is no longer used: set ticket_follows_finding and check_result_comments with PUT /api/v1/integrations/{id}/ticket-sync", shared.ErrValidation)
}

// ParseMappingConfig builds a MappingConfig from an integration's JSONB config.
// It starts from DefaultMappingConfig and overlays any overrides found under
// config["ticketing"], so partial configs only change what they specify.
//
// Expected shape (all optional):
//
//	{ "ticketing": {
//	    "issue_types": { "finding": {"id": "10042", "name": "Security Finding"} },
//	    "default_priority": "P3",
//	    "severity_to_priority": { "critical": "P1", "high": "P2" },
//	    "status_inbound": { "Shipped": "fix_applied", "QA": "in_progress" }
//	}}
//
// Keys are matched case-insensitively (Jira statuses/severities vary by site).
// Status values that are not valid finding statuses are skipped (logged by the
// caller if desired) rather than corrupting the map.
func ParseMappingConfig(config map[string]any) MappingConfig {
	m := DefaultMappingConfig()

	section, ok := config["ticketing"].(map[string]any)
	if !ok {
		return m
	}

	m.IssueTypes = parseIssueTypes(section["issue_types"])
	if v, ok := stringValue(section, "default_priority"); ok {
		m.DefaultPriority = v
	}
	if v, ok := stringValue(section, "project_key"); ok {
		m.DefaultProjectKey = strings.TrimSpace(v)
	}

	if raw, ok := section["severity_to_priority"].(map[string]any); ok {
		for sev, pri := range raw {
			if p, ok := pri.(string); ok && p != "" {
				m.SeverityToPriority[strings.ToLower(strings.TrimSpace(sev))] = p
			}
		}
	}

	if raw, ok := section["status_inbound"].(map[string]any); ok {
		for jiraStatus, target := range raw {
			t, ok := target.(string)
			if !ok || t == "" {
				continue
			}
			fs, err := vulnerability.ParseFindingStatus(t)
			if err != nil || !fs.IsTicketInboundTarget() {
				// Skip an invalid or closing target (resolved, false_positive,
				// accepted, duplicate), keep the rest. Saving such a config is
				// refused (ValidateTicketingConfig); this covers rows stored
				// before that check.
				continue
			}
			m.StatusInbound[strings.ToLower(strings.TrimSpace(jiraStatus))] = fs
		}
	}

	// Outbound: key is a finding status (validated), value is a free-form Jira
	// status name (workflow-specific, not validated server-side).
	if raw, ok := section["status_outbound"].(map[string]any); ok {
		for findingStatus, target := range raw {
			t, ok := target.(string)
			if !ok || t == "" {
				continue
			}
			if _, err := vulnerability.ParseFindingStatus(findingStatus); err != nil {
				continue // skip unknown finding-status keys
			}
			m.StatusOutbound[strings.ToLower(strings.TrimSpace(findingStatus))] = t
		}
	}

	if raw, ok := section["routing"].([]any); ok {
		m.Routing = parseRoutingRules(raw)
	}

	return m
}

// parseRoutingRules reads config.ticketing.routing — an array of
// {match:{severity,tag,scope,criticality,asset_group}, project_key, issue_type}.
// Rules without a project_key are dropped (they could never route anywhere).
func parseRoutingRules(raw []any) []RoutingRule {
	rules := make([]RoutingRule, 0, len(raw))
	for _, item := range raw {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		projectKey := strings.TrimSpace(stringFromAny(obj["project_key"]))
		if projectKey == "" {
			continue // a rule with no destination is meaningless
		}
		rule := RoutingRule{
			ProjectKey: projectKey,
			IssueType:  strings.TrimSpace(stringFromAny(obj["issue_type"])),
		}
		if match, ok := obj["match"].(map[string]any); ok {
			rule.Severity = lowerStringSlice(match["severity"])
			rule.Tag = lowerStringSlice(match["tag"])
			rule.Scope = lowerStringSlice(match["scope"])
			rule.Criticality = lowerStringSlice(match["criticality"])
			rule.AssetGroup = lowerStringSlice(match["asset_group"])
		}
		rules = append(rules, rule)
	}
	return rules
}

// lowerStringSlice coerces a JSON value (a single string or an array of
// strings) into a lower-cased, trimmed, non-empty string slice.
func lowerStringSlice(v any) []string {
	var out []string
	switch t := v.(type) {
	case string:
		if s := strings.ToLower(strings.TrimSpace(t)); s != "" {
			out = append(out, s)
		}
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func stringFromAny(v any) string {
	s, _ := v.(string)
	return s
}

func stringValue(m map[string]any, key string) (string, bool) {
	v, ok := m[key].(string)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

// RouteContext carries the finding + asset attributes a RoutingRule matches
// against. Finding-level fields (severity, tags) are always available; the
// asset-level fields are populated by an AssetRouteResolver when one is wired,
// and are otherwise empty (so asset-conditioned rules simply don't match).
type RouteContext struct {
	Severity    string
	Tags        []string
	Scope       string
	Criticality string
	Groups      []string
}

// matches reports whether every non-empty condition of the rule is satisfied by
// the context (conditions AND'd; values within a condition OR'd; empty = any).
func (r RoutingRule) matches(rc RouteContext) bool {
	return matchScalar(r.Severity, rc.Severity) &&
		matchScalar(r.Scope, rc.Scope) &&
		matchScalar(r.Criticality, rc.Criticality) &&
		matchOverlap(r.Tag, rc.Tags) &&
		matchOverlap(r.AssetGroup, rc.Groups)
}

// matchScalar: empty filter = wildcard; else the (lower-cased) value must be in
// the filter.
func matchScalar(filter []string, value string) bool {
	if len(filter) == 0 {
		return true
	}
	value = strings.ToLower(strings.TrimSpace(value))
	for _, f := range filter {
		if f == value {
			return true
		}
	}
	return false
}

// matchOverlap: empty filter = wildcard; else any value must be in the filter.
func matchOverlap(filter, values []string) bool {
	if len(filter) == 0 {
		return true
	}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		for _, f := range filter {
			if f == v {
				return true
			}
		}
	}
	return false
}

// RouteFor returns the first routing rule that matches the context, or
// (RoutingRule{}, false) when none match.
func (m MappingConfig) RouteFor(rc RouteContext) (RoutingRule, bool) {
	for _, rule := range m.Routing {
		if rule.matches(rc) {
			return rule, true
		}
	}
	return RoutingRule{}, false
}

// findingClass is the finding's priority class as text, "" when it has none.
func findingClass(f *vulnerability.Finding) string {
	if pc := f.PriorityClass(); pc != nil {
		return string(*pc)
	}
	return ""
}
