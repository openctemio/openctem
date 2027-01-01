package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/asset"
	"github.com/openctemio/openctem/server/internal/app/attack"
	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/app/findingdetails"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/findinglifecycle"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
	"github.com/openctemio/openctem/server/pkg/querylang"
)

// toolInputError is a tool argument-validation error whose message is safe to
// return to the client verbatim. Any other error is redacted by the dispatcher.
type toolInputError struct{ msg string }

func (e toolInputError) Error() string { return e.msg }

// actingUser returns the caller's user: the API key's or MCP connection's
// owning user (set by APIKeyAuth), or the signed-in person when the tools run
// for the in-product assistant on the person's own session.
func actingUser(ctx context.Context) string { return middleware.GetUserID(ctx) }

// callerIsAdmin is the administrator bypass a tool read passes to the
// finding and asset services: the one of the person's REST request
// (middleware.IsAdmin) when the tools run on their session, and of a
// connection that reads what its person reads while that person is an
// administrator. Never for a key or a narrow connection.
func callerIsAdmin(ctx context.Context) bool {
	return !middleware.ReadsOnOwnScope(ctx) && middleware.ReadsAsAdmin(ctx)
}

// mcpDefaultLimit / mcpMaxLimit bound how many rows a list tool returns, so an
// AI client can't pull an unbounded result set into its context.
const (
	mcpDefaultLimit = 25
	mcpMaxLimit     = 100
)

// parseToolArgs unmarshals an optional-filter tool's arguments. Empty/omitted
// arguments are fine (the tool runs with defaults); malformed JSON is surfaced
// as a toolInputError instead of being silently swallowed into a default result.
func parseToolArgs(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		var ie toolInputError
		if errors.As(err, &ie) {
			return ie
		}
		return toolInputError{"invalid arguments: malformed JSON"}
	}
	return nil
}

func clampLimit(n int) int {
	if n <= 0 {
		return mcpDefaultLimit
	}
	if n > mcpMaxLimit {
		return mcpMaxLimit
	}
	return n
}

// --- compact DTOs (domain entities expose getters, not JSON fields) ----------

type mcpFindingDTO struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// DisplayTitle is "<title> on <target>": one finding as one string.
	DisplayTitle string `json:"display_title,omitempty"`
	Severity     string `json:"severity"`
	Status       string `json:"status"`
	// Turn is who the finding waits for (check, fix, approver, platform, none).
	Turn string `json:"turn,omitempty"`
	// Reviewer checks it, ReviewerAI is the person whose AI works on it now,
	// TriagedBy made the last triage decision. An application is told no
	// names of people: see mcpWho.
	Reviewer       string     `json:"reviewer,omitempty"`
	ReviewerAI     string     `json:"reviewer_ai,omitempty"`
	TriagedBy      string     `json:"triaged_by,omitempty"`
	TriagedAt      *time.Time `json:"triaged_at,omitempty"`
	TriageDecision string     `json:"triage_decision,omitempty"`
	CVE            string     `json:"cve,omitempty"`
	AssetID        string     `json:"asset_id,omitempty"`
	Source         string     `json:"source,omitempty"`
	// Priority, KEV, EPSS and SLA as the findings list shows them.
	PriorityClass   string     `json:"priority_class,omitempty"`
	KEV             bool       `json:"kev"`
	EPSSScore       *float64   `json:"epss_score,omitempty"`
	SLAStatus       string     `json:"sla_status,omitempty"`
	SLADeadline     *time.Time `json:"sla_deadline,omitempty"`
	FirstDetectedAt time.Time  `json:"first_detected_at"`
	// ConsoleURL is the finding's page (connected applications and keys only).
	ConsoleURL string `json:"console_url,omitempty"`
	// AssetOutOfScope: the finding is hidden now, because its asset is not
	// the organization's, retired or archived.
	AssetOutOfScope bool `json:"asset_out_of_scope,omitempty"`
	// NotSeenSince and Held: see mcp_finding_flags.go.
	NotSeenSince *time.Time `json:"not_seen_since,omitempty"`
	Held         []string   `json:"held,omitempty"`
	// AICheck is what an AI last concluded; absent where none did.
	AICheck *mcpAICheck `json:"ai_check,omitempty"`
}

// mcpAICheck is an opinion beside the finding: its status does not follow it.
type mcpAICheck struct {
	Result  string    `json:"result"`
	KnownBy string    `json:"known_by,omitempty"`
	Needs   []string  `json:"needs"`
	At      time.Time `json:"at"`
	// Current is false when the finding changed since: check it again.
	Current bool `json:"current"`
	// Disputed: results contradict each other about it.
	Disputed bool `json:"disputed"`
}

func toMCPAICheck(c vulnerability.FindingAICheck) *mcpAICheck {
	return &mcpAICheck{Result: string(c.Result), KnownBy: string(c.KnownBy), Needs: append([]string{}, c.Needs...), At: c.At,
		Current: c.Current, Disputed: c.Disputed}
}

// What an application is told of a person a finding names: never an id and
// never a name. The person sees the names on the finding's page.
const (
	mcpMe           = "me"
	mcpSomebodyElse = "somebody else"
	mcpNobody       = "nobody"
)

// mcpWho says whether id is me, the person the application acts for.
func mcpWho(id, me string) string {
	if me != "" && id == me {
		return mcpMe
	}
	return mcpSomebodyElse
}

func (d *mcpFindingDTO) setPeople(p vulnerability.FindingPeople, me string) {
	r := toFindingPeople(p)
	d.Reviewer, d.TriagedBy = mcpNobody, mcpNobody
	if r.Reviewer != nil {
		d.Reviewer = mcpWho(r.Reviewer.ID, me)
	}
	if r.ReviewerAI != nil {
		d.ReviewerAI = mcpWho(r.ReviewerAI.ID, me)
	}
	if r.TriagedBy != nil {
		d.TriagedBy = mcpWho(r.TriagedBy.ID, me)
	}
	d.TriagedAt, d.TriageDecision = r.TriagedAt, r.TriageDecision
}

// toFindingDTO is one finding of a list. whole: see wholeAddresses.
func toFindingDTO(f *vulnerability.Finding, assetName string, whole bool) mcpFindingDTO {
	return mcpFindingDTO{
		ID:           f.ID().String(),
		Title:        findingdetails.Title(f, f.Title(), whole),
		DisplayTitle: shownDisplayTitle(f, assetName, whole),
		Severity:     string(f.Severity()),
		Status:       string(f.Status()),
		CVE:          f.CVEID(),
		AssetID:      f.AssetID().String(),
		Source:       string(f.Source()),
		PriorityClass: func() string {
			if pc := f.PriorityClass(); pc != nil {
				return string(*pc)
			}
			return ""
		}(),
		KEV:             f.IsInKEV(),
		EPSSScore:       f.EPSSScore(),
		SLAStatus:       string(f.ReportedSLAStatus()),
		SLADeadline:     f.SLADeadline(),
		FirstDetectedAt: f.FirstDetectedAt(),
		AssetOutOfScope: f.AssetOutOfScope(),
		NotSeenSince:    mcpNotSeenSince(f),
		Held:            mcpHeld(f),
	}
}

type mcpAssetDTO struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Criticality string `json:"criticality"`
	Exposure    string `json:"exposure"`
	// RiskScore is 0..100 from the asset's open findings (0: no open finding
	// scored); RiskScoredAt is when it was last computed.
	RiskScore    int        `json:"risk_score"`
	RiskScoredAt *time.Time `json:"risk_scored_at,omitempty"`
}

func toAssetDTO(a *assetdom.Asset) mcpAssetDTO {
	return mcpAssetDTO{
		ID:           a.ID().String(),
		Name:         a.Name(),
		Type:         string(a.Type()),
		Criticality:  string(a.Criticality()),
		Exposure:     string(a.Exposure()),
		RiskScore:    a.RiskScore(),
		RiskScoredAt: a.RiskScoredAt(),
	}
}

// requireActingUser returns the key owner's user ID, or a toolInputError when the
// key has no owning user. Pentest campaign/finding reads are gated by the owner's
// campaign membership; a user-less key therefore must NOT reach the membership
// filter (with an empty viewer, ListAllPentestFindings would skip its subquery
// and leak every campaign finding) — so we fail closed here.
func requireActingUser(ctx context.Context) (string, error) {
	u := actingUser(ctx)
	if u == "" {
		return "", toolInputError{"this API key has no owning user; pentest campaign data requires a user-scoped key"}
	}
	return u, nil
}

// buildTools registers every read-only tool. Each executor reads its tenant from
// the (already-authenticated) tenantID argument the dispatcher passes — never
// from the tool's own arguments — so scope can't be widened by a caller.
func (h *MCPHandler) buildTools() []mcpTool {
	return append([]mcpTool{
		{
			Name: "list_findings",
			Description: "Findings you can see, with the list's filters and order. " +
				"Comma lists are OR within a filter; filters are ANDed; filter takes " +
				"the search box syntax for anything else. Without filters a connected application gets " +
				"open ones, no compliance checks and usually no informational ones; left_out counts the rest: state=closed, " +
				"practice=compliance or severity=info shows them. Paged by page and limit; total stops at 10,000 (total_capped). A finding is one issue on one asset with its own " +
				"status: one CVE can be false_positive on one asset and new on another." + mcpUntrustedHint,
			InputSchema:  json.RawMessage(mcpFindingListSchema),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolListFindings,
		},
		{
			Name:         "get_finding",
			Description:  mcpGetFindingDescription + mcpUntrustedHint,
			InputSchema:  json.RawMessage(mcpGetFindingSchema),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolGetFinding,
		},
		{
			Name: "finding_stats",
			Description: "Counts of the findings you can see. " + mcpFindingStatsNote +
				"The same findings as list_active_cves: kev_open equals its open_kev_findings " +
				"total.",
			InputSchema:  json.RawMessage(`{"type":"object","properties":{}}`),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolFindingStats,
		},
		{
			Name: "list_active_cves",
			Description: "List the CVEs of open findings you can see, one row per CVE named on a finding, " +
				"riskiest first (priority, KEV, emerging threat, EPSS, CVSS, assets). Title, CVSS and EPSS " +
				"come from the vulnerability catalog when the CVE is in it (catalog_status \"in catalog\"), " +
				"otherwise from the findings (\"not in catalog\"). open_kev_findings counts the open known " +
				"exploited findings, the same count as finding_stats kev_open. Status stays per finding and " +
				"per asset. Filters: kev_only (CISA Known Exploited), min_epss (0..1 exploit-probability " +
				"floor), severity (of the findings)." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"kev_only":{"type":"boolean"},` +
				`"min_epss":{"type":"number","description":"0..1 EPSS floor"},` +
				`"severity":{"type":"string"},` +
				`"page":{"type":"integer","description":"page number, from 1"},` +
				`"limit":{"type":"integer","description":"rows per page (default 25, max 100)"}}}`),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolListActiveCVEs,
		},
		{
			Name: "explain_finding_priority",
			Description: "Explain why a finding has its priority (KEV / EPSS / reachability / " +
				"severity weighting), scoped to this tenant. Read-only; does not reclassify.",
			InputSchema:  json.RawMessage(`{"type":"object","properties":{"finding_id":{"type":"string","format":"uuid","description":"finding UUID"}},"required":["finding_id"]}`),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolExplainPriority,
		},
		{
			Name: "list_finding_transitions",
			Description: "The status moves of a finding this key may make, from the one transition engine every " +
				"status change uses: each move with allowed, how (direct, an approval request, the duplicate picker), " +
				"the inputs it needs, or the reason codes why not: missing_permission is a right the user lacks, connection_lacks_right one " +
				"they have and may use themselves at console_url. pending_request is a request that waits for its decision; " +
				"until then no other can be made. Read-only." + mcpUntrustedHint,
			InputSchema:  json.RawMessage(`{"type":"object","properties":{"finding_id":{"type":"string","format":"uuid","description":"finding UUID"}},"required":["finding_id"]}`),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolListFindingTransitions,
		},
		{
			Name: "get_exposure_chains",
			Description: "Shortest possible attack-path hop-chains from public entry points to assets " +
				"carrying open KEV/critical findings (crown jewels), for this tenant. Each chain is built from " +
				"asset relationships and findings and is NOT proven (proof: possible): call it a possible path, " +
				"never a confirmed one. length 0 is an asset " +
				"exposed directly (it is its own entry point); summary.multi_hop_chains counts the others, " +
				"and relationship_note says when no asset relationships exist to build longer paths." + mcpUntrustedHint,
			InputSchema:  json.RawMessage(`{"type":"object","properties":{}}`),
			RequiredPerm: string(permission.AttackPathsRead),
			Module:       moduledom.ModuleAttackSurface,
			call:         h.toolExposureChains,
		},
		{
			Name: "list_remediation_groups",
			Description: "List remediation groups (solution families): each is the set of open " +
				"findings one fix resolves, with finding/asset counts and severity breakdown, most findings " +
				"first. Paged: page and limit, with total and next_page." + mcpUntrustedHint,
			InputSchema:  json.RawMessage(mcpPageSchema),
			RequiredPerm: string(permission.FindingsRead),
			call:         h.toolListRemediationGroups,
		},
		{
			Name: "list_assets",
			Description: "List this tenant's assets, riskiest first. risk_score is 0..100 from the " +
				"asset's open findings (0: no open finding scored), risk_scored_at when it was computed. " +
				"Filters: exposure (public/private/unknown), criticality, free-text search." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{` +
				`"exposure":{"type":"string","description":"public|private|unknown"},` +
				`"criticality":{"type":"string"},` +
				`"search":{"type":"string"},` +
				`"page":{"type":"integer","description":"page number, from 1"},` +
				`"limit":{"type":"integer","description":"rows per page (default 25, max 100)"}}}`),
			RequiredPerm: string(permission.AssetsRead),
			call:         h.toolListAssets,
		},
		{
			Name:         "compliance_posture",
			Description:  "Compliance posture rollup for this tenant: framework/control totals and overdue controls.",
			InputSchema:  json.RawMessage(`{"type":"object","properties":{}}`),
			RequiredPerm: string(permission.ComplianceFrameworksRead),
			Module:       moduledom.ModuleCompliance,
			call:         h.toolCompliancePosture,
		},
	}, slices.Concat(h.buildAssetTools(), h.buildPentestTools(), h.buildTaskTools())...)
}

// --- tool executors ----------------------------------------------------------

// mcpPageSchema is the input of a list tool with paging only.
const mcpPageSchema = `{"type":"object","properties":{` +
	`"page":{"type":"integer","description":"from 1"},` +
	`"limit":{"type":"integer","description":"rows per page (default 25, max 100)"}}}`

// mcpFindingListSchema is list_findings' input: the findings list's
// filters under plain names.
var mcpFindingListSchema = `{"type":"object","properties":{` +
	`"view":{"type":"string","description":"id or exact name of a saved view (list_saved_views); the other params replace its filters field by field"},` +
	`"filter":{"type":"string","description":"` + mcpFilterHint + `, e.g. severity>=high kev=true -status:accepted observation=stale verification_state=held"},` +
	`"severity":{"type":"string","description":"comma list of critical|high|medium|low|info|none"},` +
	`"status":{"type":"string","description":"comma list of new|confirmed|in_progress|fix_applied|resolved|false_positive|accepted|duplicate"},` +
	`"state":{"type":"string","description":"open|fixed|dispositioned|closed (status groups)"},` +
	`"turn":{"type":"string","description":"who it waits for, comma list of check (is it real, does the fix hold), fix, approver (a status request), platform (a retest runs)"},` +
	`"reviewer":{"type":"string","description":"who checks it: me, nobody, or a person's id"},` +
	`"triaged_by":{"type":"string","description":"who made the last triage decision: me, or a person's id"},` +
	`"source":{"type":"string","description":"e.g. sca,sast,dast,secret,iac,container,pentest"},` +
	`"practice":{"type":"string","description":"comma list of aspm|infra|external|cloud|compliance|offensive|identity|runtime|other; compliance = benchmark check results"},` +
	`"exclude_practice":{"type":"string","description":"comma list of practices to leave out, e.g. compliance"},` +
	`"compliance_result":{"type":"string","description":"comma list of pass|fail|manual|not_applicable|error|unknown"},` +
	`"informational":{"type":"boolean","description":"only severity info or none; false leaves them out"},` +
	`"ai_checked":{"type":"boolean","description":"an AI concluded something that still holds (ai_check); false: the others"},` +
	`"search":{"type":"string","description":"free text over title, rule, CVE, asset name and, where details are allowed, the file; for a host use asset_name"},` +
	`"asset_id":{"type":"string","description":"comma list of asset UUIDs"},` +
	`"asset_type":{"type":"string","description":"comma list, e.g. domain,subdomain,repository"},` +
	`"asset_domain":{"type":"string","description":"comma list of domains: example.com is the name and all under it (its addresses, services, certificates); *.example.com only under it"},` +
	`"asset_name":{"type":"string","description":"asset name pattern: * any characters, ? one (e.g. api-*)"},` +
	`"cve":{"type":"string","description":"comma list of CVE ids"},` +
	`"kev":{"type":"boolean","description":"known exploited (CISA KEV) or not"},` +
	`"min_epss":{"type":"number","description":"0..1 EPSS floor"},` +
	`"priority_class":{"type":"string","description":"comma list of P0|P1|P2|P3"},` +
	`"sla_status":{"type":"string","description":"e.g. on_track,warning,overdue,exceeded"},` +
	`"assignee":{"type":"string","description":"me, or a user UUID"},` +
	`"created_after":{"type":"string","description":"RFC 3339 time or YYYY-MM-DD"},` +
	`"created_before":{"type":"string"},` +
	`"updated_after":{"type":"string","description":"updated since. To poll for changes also send out_of_scope=include, or ones that came while their asset was out of scope are missed"},` +
	`"updated_before":{"type":"string"},` +
	`"out_of_scope":{"type":"string","description":"findings whose asset is not ours, retired or archived: exclude (default), only or include (marked asset_out_of_scope)"},` +
	`"sort":{"type":"string","description":"field, - prefix for descending; fields: ` +
	strings.Join(vulnerability.FindingFields.SortableFields(nil), ", ") + `; most overdue first is open_sla_deadline; default priority, severity, newest"},` +
	`"page":{"type":"integer","description":"from 1"},` +
	`"limit":{"type":"integer","description":"rows per page (default 25, max 100)"}}}`

type findingListArgs struct {
	View          string   `json:"view"`
	Filter        string   `json:"filter"`
	Severity      string   `json:"severity"`
	Status        string   `json:"status"`
	State         string   `json:"state"`
	Turn          string   `json:"turn"`
	Reviewer      string   `json:"reviewer"`
	TriagedBy     string   `json:"triaged_by"`
	Source        string   `json:"source"`
	Practice      string   `json:"practice"`
	ExclPractice  string   `json:"exclude_practice"`
	ComplianceRes string   `json:"compliance_result"`
	Search        string   `json:"search"`
	AssetID       string   `json:"asset_id"`
	AssetType     string   `json:"asset_type"`
	AssetDomain   string   `json:"asset_domain"`
	AssetName     string   `json:"asset_name"`
	CVE           string   `json:"cve"`
	KEV           *bool    `json:"kev"`
	MinEPSS       *float64 `json:"min_epss"`
	PriorityClass string   `json:"priority_class"`
	SLAStatus     string   `json:"sla_status"`
	Assignee      string   `json:"assignee"`
	CreatedAfter  string   `json:"created_after"`
	CreatedBefore string   `json:"created_before"`
	UpdatedAfter  string   `json:"updated_after"`
	UpdatedBefore string   `json:"updated_before"`
	OutOfScope    string   `json:"out_of_scope"`
	Informational *bool    `json:"informational"`
	AIChecked     *bool    `json:"ai_checked"`
	Sort          string   `json:"sort"`
	Page          int      `json:"page"`
	Limit         int      `json:"limit"`
}

// findingSortNames are names an AI application tries for a sort because the
// filter, or the row it reads, is called so; each with the list's own name.
const findingSortNames = "cvss=cvss_score epss=epss_score kev=is_in_kev priority=priority_class " +
	"first_seen=first_detected_at last_seen=last_seen_at created=created_at updated=updated_at"

// findingSortColumn is the list's own name for one of findingSortNames, ""
// for any other.
func findingSortColumn(name string) string {
	for _, pair := range strings.Fields(findingSortNames) {
		if tried, own, _ := strings.Cut(pair, "="); tried == name {
			return own
		}
	}
	return ""
}

// findingSortWords puts the list's own names in a sort. The SLA status has no
// order of its own: asked for either way, the most overdue open finding is
// first. Any other name goes on as sent, and the list answers with its choices.
func findingSortWords(sort string) string {
	keys := strings.Split(sort, ",")
	for i, k := range keys {
		k = strings.TrimSpace(k)
		name := strings.ToLower(strings.TrimPrefix(k, "-"))
		switch own := findingSortColumn(name); {
		case name == "sla_status" || name == "sla":
			k = "open_sla_deadline"
		case own != "" && strings.HasPrefix(k, "-"):
			k = "-" + own
		case own != "":
			k = own
		}
		keys[i] = k
	}
	return strings.Join(keys, ",")
}

// values renders the arguments as the findings list's query params, so the
// list's own parser validates them (unknown values, bad times, unsortable
// fields are refused).
func (a findingListArgs) values() (url.Values, error) {
	q := url.Values{}
	set := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			q.Set(k, v)
		}
	}
	set("severity", strings.ToLower(a.Severity))
	set("status", strings.ToLower(a.Status))
	set("state", strings.ToLower(a.State))
	set("turn", strings.ToLower(a.Turn))
	person := func(field, v string) {
		if v = strings.ToLower(strings.TrimSpace(v)); v != "me" && v != "nobody" {
			field += "_id"
		}
		set(field, v)
	}
	person("reviewer", a.Reviewer)
	person("triaged_by", a.TriagedBy)
	set("source", strings.ToLower(a.Source))
	set("practice", strings.ToLower(a.Practice))
	set("practice_not", strings.ToLower(a.ExclPractice))
	set("compliance_result", strings.ToLower(a.ComplianceRes))
	set("q", a.Search)
	set("asset_id", a.AssetID)
	set("asset_type", strings.ToLower(a.AssetType))
	set("asset_domain", a.AssetDomain)
	set("asset_name", a.AssetName)
	set("cve_id", strings.ToUpper(a.CVE))
	set("priority_class", strings.ToUpper(a.PriorityClass))
	set("sla_status", strings.ToLower(a.SLAStatus))
	set("created_at_gte", a.CreatedAfter)
	set("created_at_lte", a.CreatedBefore)
	set("updated_at_gte", a.UpdatedAfter)
	set("updated_at_lte", a.UpdatedBefore)
	set(scope.OutOfScopeFilter, strings.ToLower(a.OutOfScope))
	set("sort", findingSortWords(a.Sort))
	if a.KEV != nil {
		q.Set("is_in_kev", fmt.Sprint(*a.KEV))
	}
	if a.Informational != nil {
		q.Set("informational", fmt.Sprint(*a.Informational))
	}
	if a.AIChecked != nil {
		q.Set("ai_checked", fmt.Sprint(*a.AIChecked))
	}
	if a.MinEPSS != nil {
		if *a.MinEPSS < 0 || *a.MinEPSS > 1 {
			return nil, toolInputError{"min_epss must be between 0 and 1"}
		}
		q.Set("epss_score_gte", fmt.Sprint(*a.MinEPSS))
	}
	switch as := strings.TrimSpace(a.Assignee); {
	case as == "":
	case strings.EqualFold(as, "me"):
		q.Set("related_to", "me")
	default:
		q.Set("assigned_to", as)
	}
	page, limit := pageOf(a.Page, a.Limit)
	q.Set("page", fmt.Sprint(page))
	q.Set("per_page", fmt.Sprint(limit))
	return q, nil
}

// pageOf normalizes a tool's page and limit.
func pageOf(page, limit int) (int, int) {
	return min(max(page, 1), pagination.MaxPage), clampLimit(limit)
}

// filterInputError turns a findings filter refusal into a tool input error
// naming the parameter and the reason (both from the parser, never data).
func filterInputError(err error) error {
	fe, ok := filterspec.AsError(err)
	if !ok || len(fe.Details) == 0 {
		return err
	}
	parts := make([]string, 0, len(fe.Details))
	for _, d := range fe.Details {
		parts = append(parts, d.Param+": "+d.Reason)
	}
	return toolInputError{"invalid filter: " + strings.Join(parts, "; ")}
}

// toolListFindings is the findings list (GET /findings) for the key's owner:
// the same parser, compiled filter, order and paging as the console's page,
// as the same caller as the other MCP findings tools. Pentest findings of
// campaigns kept away from AI applications are left out in SQL.
func (h *MCPHandler) toolListFindings(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a findingListArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if middleware.GetMCPPrincipal(ctx) == nil || a.UpdatedAfter != "" {
		// A key's script gets what it asks for, and a client that polls for
		// changes also needs the findings that were closed.
		return h.listFindings(ctx, tenantID, a)
	}
	return h.listFindingsAsPage(ctx, tenantID, &a)
}

// listFindingsAsPage is the list a person sees on the Findings page: its
// default filters where the arguments leave them open, and in left_out how
// many findings those leave out. a holds the filters it used afterwards.
func (h *MCPHandler) listFindingsAsPage(ctx context.Context, tenantID string, a *findingListArgs) (map[string]any, error) {
	if strings.TrimSpace(a.View) != "" {
		// A saved view says itself what it shows, as on the page.
		return h.listFindings(ctx, tenantID, *a)
	}
	anyState := a.State == ""
	d := applyListDefault(a, h.includesInformational(ctx, tenantID))
	d.closed = anyState && a.State != ""
	res, err := h.listFindings(ctx, tenantID, *a)
	if err != nil {
		return nil, err
	}
	return res, h.addLeftOut(ctx, tenantID, *a, d, res)
}

// queryFindings runs the findings list as the caller, without what AI
// applications may not read.
func (h *MCPHandler) queryFindings(ctx context.Context, tenantID string, a findingListArgs) (finding.FindingListPage, *filterspec.Spec, error) {
	var none finding.FindingListPage
	spec, caller, err := h.findingQuery(ctx, tenantID, a)
	if err != nil {
		return none, spec, err
	}
	res, err := h.findings.ListFindingsBySpec(ctx, caller, spec)
	if err != nil {
		return none, spec, filterInputError(err)
	}
	return res, spec, nil
}

// findingQuery is the filter of the arguments and who asks. The caller leaves
// out what AI applications may not read.
func (h *MCPHandler) findingQuery(ctx context.Context, tenantID string, a findingListArgs) (*filterspec.Spec, finding.FilterCaller, error) {
	var none finding.FilterCaller
	q, err := a.values()
	if err != nil {
		return nil, none, err
	}
	spec, err := filterspec.ParseValues(q, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict, NoAliases: true,
		Has: func(p string) bool { return middleware.HasPermission(ctx, p) }})
	if err != nil {
		return spec, none, filterInputError(err)
	}
	if spec, err = h.withSavedView(ctx, tenantID, spec, a.View); err != nil {
		return spec, none, err
	}
	if spec, err = withMCPFilter(ctx, tenantID, querylang.Findings, vulnerability.FindingFields, spec, a.Filter); err != nil {
		return spec, none, err
	}
	if err := tooManyConditions(spec); err != nil {
		return spec, none, err
	}
	if err := h.filtersByWhatIsSent(ctx, spec, false); err != nil {
		return spec, none, err
	}
	aiTLPs, err := h.aiAllowedTLPs(ctx, tenantID)
	if err != nil {
		return spec, none, err
	}
	caller := h.filterCaller(ctx, tenantID)
	caller.PentestAIAllowTLP = aiTLPs
	return spec, caller, nil
}

func (h *MCPHandler) listFindings(ctx context.Context, tenantID string, a findingListArgs) (map[string]any, error) {
	res, spec, err := h.queryFindings(ctx, tenantID, a)
	if err != nil {
		return nil, err
	}
	turns, err := h.findings.FindingTurns(ctx, tenantID, res.Data)
	if err != nil {
		return nil, err
	}
	people, err := h.findings.FindingPeople(ctx, tenantID, res.Data)
	if err != nil {
		return nil, err
	}
	checks, err := h.findings.FindingAIChecks(ctx, tenantID, res.Data)
	if err != nil {
		return nil, err
	}
	out := make([]mcpFindingDTO, 0, len(res.Data))
	names := map[string]string{}
	for _, f := range res.Data {
		dto := toFindingDTO(f, h.findingAssetName(ctx, tenantID, f, names), h.wholeAddresses(ctx, f))
		dto.Turn = string(turns[f.ID()])
		dto.setPeople(people[f.ID()], actingUser(ctx))
		if c, ok := checks[f.ID()]; ok {
			dto.AICheck = toMCPAICheck(c)
		}
		dto.ConsoleURL = h.findingURL(ctx, tenantID, dto.ID)
		out = append(out, dto)
	}
	meta := pageMeta(pagination.Pagination{Page: spec.Page, PerPage: spec.PerPage}, res.Total)
	noteCappedTotal(meta, res.TotalCapped)
	meta["status_note"] = mcpStatusNote
	if hasFindingFlags(out) {
		meta["flags_note"] = mcpFlagsNote
	}
	if err := h.noteHeld(ctx, tenantID, spec, meta); err != nil {
		return nil, err
	}
	if note := h.searchNote(ctx, spec); note != "" {
		meta["search_note"] = note
	}
	if u := h.findingsListURL(a, tenantID); u != "" && middleware.IsDelegatedCredential(ctx) {
		meta["console_url"] = u
	}
	h.noteScope(ctx, tenantID, meta)
	return untrustedResult(map[string]any{"findings": out}, meta), nil
}

// findingsListURL is the Findings page with the filter of a, where the person
// goes on with the list and exports it. "" when the page cannot show the same.
func (h *MCPHandler) findingsListURL(a findingListArgs, tenantID string) string {
	q, err := a.values()
	if err != nil || strings.TrimSpace(a.View) != "" {
		return ""
	}
	q.Del("page")
	q.Del("per_page")
	if f := strings.TrimSpace(a.Filter); f != "" {
		q.Set("fq", f)
	}
	path := findingsPage(q)
	if path == "" {
		return ""
	}
	return h.consoleURL(path, tenantID)
}

// mcpHeldNote tells a model what held_for_a_check counts.
const mcpHeldNote = "held_for_a_check of these findings wait for a check (the target refused or slowed the scan): " +
	"they are listed here but left out of risk figures and dashboard counts, so say how many are held"

// noteHeld says how many of the findings the list selects are held.
func (h *MCPHandler) noteHeld(ctx context.Context, tenantID string, spec *filterspec.Spec, meta map[string]any) error {
	aiTLPs, err := h.aiAllowedTLPs(ctx, tenantID)
	if err != nil {
		return err
	}
	caller := h.filterCaller(ctx, tenantID)
	caller.PentestAIAllowTLP = aiTLPs
	n, err := h.findings.CountHeldBySpec(ctx, caller, spec)
	if err != nil {
		return err
	}
	if n > 0 {
		meta["held_for_a_check"], meta["held_note"] = n, mcpHeldNote
	}
	return nil
}

// The words a model reads beside a total that stopped counting, so it never
// repeats the limit as if it were the number of findings.
const mcpCappedTotalNote = "more than 10,000 findings match: counting stopped at total, so say \"more than 10,000\". " +
	"finding_stats has the exact counts of the organization."

// noteCappedTotal marks a findings total that stopped counting.
func noteCappedTotal(meta map[string]any, capped bool) {
	if capped {
		meta["total_capped"], meta["total_note"] = true, mcpCappedTotalNote
	}
}

// findingAssetName names f's asset for its display title. The person may read
// the finding without the asset being in their data scope (it is assigned to
// them, or the asset was moved since): they see its name then, as on the
// finding's page, and nothing else of it. The read is bound to the tenant
// only, so call it for a finding the caller already read. cache (may be nil)
// saves repeat lookups on a page; a failed read leaves the name out.
func (h *MCPHandler) findingAssetName(ctx context.Context, tenantID string, f *vulnerability.Finding, cache map[string]string) string {
	id := f.AssetID().String()
	if name, ok := cache[id]; ok {
		return name
	}
	name := ""
	if a := h.findingAsset(ctx, tenantID, f); a != nil {
		name = a.Name()
	}
	if cache != nil {
		cache[id] = name
	}
	return name
}

// findingAsset is f's asset, nil when it cannot be read. The rule of
// findingAssetName holds: only its name, and what follows from its type for
// the finding's target, may be shown.
func (h *MCPHandler) findingAsset(ctx context.Context, tenantID string, f *vulnerability.Finding) *assetdom.Asset {
	if h.assets == nil || f.AssetID().IsZero() {
		return nil
	}
	a, err := h.assets.GetAsset(ctx, tenantID, f.AssetID().String())
	if err != nil {
		return nil
	}
	return a
}

// mcpFindingStatsNote tells a model which states each figure of finding_stats
// counts, so a count of every state is never repeated as the open one.
const mcpFindingStatsNote = "open and open_by_severity count open findings only, and open_by_severity adds up " +
	"to open: use them to say how many are open, in all or of one severity. kev_open, epss_high_open and " +
	"sla_breached (past the deadline) count open findings too. total, by_severity_all_states and by_status " +
	"count every state, closed included, and each adds up to total. resolved counts status resolved only: " +
	"false positives, accepted risks, duplicates, drafts and findings in review are neither open nor resolved. " +
	"In both severity splits info means informational, severity none included. " +
	"With no filter list_findings lists the open ones: left_out, where present, counts the open findings both " +
	"leave out, which no other figure includes. "

// severityCounts is a split by severity under the names the answers use.
func severityCounts(in map[vulnerability.Severity]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[string(k)] = v
	}
	return out
}

// toolFindingStats counts what list_findings lists: a connected person gets
// the Findings page's defaults and what they leave out, a key every finding,
// as each gets from the list.
func (h *MCPHandler) toolFindingStats(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	if middleware.GetMCPPrincipal(ctx) == nil {
		return h.findingStats(ctx, tenantID, findingListArgs{})
	}
	res, err := h.sessionFindingStats(ctx, tenantID, raw)
	if err != nil {
		return nil, err
	}
	out, ok := res.(map[string]any)
	if !ok {
		return res, nil
	}
	delete(out, consoleListField)
	out[fieldSay] = statsSay(out)
	return out, nil
}

func (h *MCPHandler) findingStats(ctx context.Context, tenantID string, a findingListArgs) (map[string]any, error) {
	q, err := a.values()
	if err != nil {
		return nil, err
	}
	spec, err := filterspec.ParseValues(q, vulnerability.FindingFields, filterspec.Options{Unknown: filterspec.UnknownStrict, NoAliases: true})
	if err != nil {
		return nil, filterInputError(err)
	}
	// The findings list's compiled filter as the connection's caller: the
	// same WHERE as list_active_cves, so kev_open and the CVE list's
	// open_kev_findings count the same findings.
	aiTLPs, err := h.aiAllowedTLPs(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	caller := h.filterCaller(ctx, tenantID)
	caller.PentestAIAllowTLP = aiTLPs
	stats, err := h.findings.GetFindingStatsBySpec(ctx, caller, spec)
	if err != nil {
		return nil, err
	}
	byStatus := make(map[string]int64, len(stats.ByStatus))
	for k, v := range stats.ByStatus {
		byStatus[string(k)] = v
	}
	out := map[string]any{
		metaTotal:                stats.Total,
		stateFilterOpen:          stats.OpenCount,
		"open_by_severity":       severityCounts(stats.OpenBySeverity),
		"resolved":               stats.ResolvedCount,
		"by_severity_all_states": severityCounts(stats.BySeverity),
		"by_status":              byStatus,
		"kev_open":               stats.KevOpen,
		"epss_high_open":         stats.EpssHighOpen,
		"sla_breached":           stats.SLABreached,
	}
	h.noteScope(ctx, tenantID, out)
	return out, nil
}

type activeCVEArgs struct {
	KEVOnly  bool     `json:"kev_only"`
	MinEPSS  *float64 `json:"min_epss"`
	Severity string   `json:"severity"`
	Page     int      `json:"page"`
	Limit    int      `json:"limit"`
}

// filterCaller is the caller of a compiled findings read made by a tool:
// the key owner (never with the administrator bypass) or the signed-in person
// (with the bypass their REST request has, callerIsAdmin), and on the owner's
// own scope rows unless the connection was allowed to read all organization
// data (middleware.ReadsOnOwnScope, the same decision the data-scope enforcer
// and every REST read make). One caller for every findings tool, so their
// counts agree. It carries the fields the caller may filter by, so no tool can
// forget them.
func (h *MCPHandler) filterCaller(ctx context.Context, tenantID string) finding.FilterCaller {
	return finding.FilterCaller{
		TenantID: tenantID,
		UserID:   actingUser(ctx),
		IsAdmin:  callerIsAdmin(ctx),
		APIKey:   middleware.ReadsOnOwnScope(ctx),
		Has:      func(p string) bool { return middleware.HasPermission(ctx, p) },
		Fields:   h.filterFields(ctx),
	}
}

// mcpCVERow is a vulnerabilities list row as list_active_cves returns it:
// the list's row plus whether its catalog fields came from the catalog.
type mcpCVERow struct {
	vulnerability.CVEListItem
	CatalogStatus string `json:"catalog_status"`
}

// mcpStatusNote says that a finding's status is its own.
const mcpStatusNote = "Status is per finding: a finding is one CVE or issue on one asset, triaged on its own, " +
	"so the same CVE can be false_positive on one asset and new on another."

// toolListActiveCVEs is the vulnerabilities list (GET
// /vulnerability-exposures) for the key's owner: open findings grouped by
// the CVE they name, on the findings list's compiled filter, so the tenant,
// data scope and member visibility apply exactly as on the page. The key
// never gets an administrator's view.
func (h *MCPHandler) toolListActiveCVEs(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a activeCVEArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	args := cveListArgs{Severity: a.Severity, MinEPSS: a.MinEPSS, Page: a.Page, Limit: a.Limit}
	if a.KEVOnly {
		args.KEV = &a.KEVOnly
	}
	rows, meta, err := h.listCVEs(ctx, tenantID, args)
	if err != nil {
		return nil, err
	}
	return untrustedResult(map[string]any{"cves": rows}, meta), nil
}

func (h *MCPHandler) toolExplainPriority(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	id, err := uuidArg(raw, "finding_id")
	if err != nil {
		return nil, err
	}
	// Data-scope gate: ExplainFinding is tenant-only (no scope, no pentest gate),
	// so first resolve the finding through the SAME scoped path get_finding uses.
	// If the key's data-scope / pentest membership can't read it, this returns the
	// not-found/denied error and we never reveal priority factors — parity with
	// get_finding's 404 for out-of-scope findings.
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, id, actingUser(ctx), callerIsAdmin(ctx))
	if err != nil {
		return nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return nil, err
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{"invalid tenant"}
	}
	fid, err := shared.IDFromString(id)
	if err != nil {
		return nil, toolInputError{"invalid finding id"}
	}
	exp, err := h.priority.ExplainFinding(ctx, tid, fid)
	if err != nil {
		return nil, err
	}
	// reason and rule_name are written by people in the tenant.
	return untrustedResult(priorityFor(ctx, *exp), map[string]any{aiCheckFindingID: id}), nil
}

// toolListFindingTransitions lists the key owner's allowed moves of one
// finding, resolved through the same scoped read as get_finding (out of scope
// is not found).
func (h *MCPHandler) toolListFindingTransitions(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	id, err := uuidArg(raw, "finding_id")
	if err != nil {
		return nil, err
	}
	f, err := h.findings.GetFindingWithScope(ctx, tenantID, id, actingUser(ctx), callerIsAdmin(ctx))
	if err != nil {
		return nil, err
	}
	if err := h.checkFindingAI(ctx, tenantID, f); err != nil {
		return nil, err
	}
	transitions, status, err := h.findingMoves(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	meta := map[string]any{aiCheckFindingID: id, argStatus: status.String()}
	pending, err := h.pendingRequest(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if u := h.findingURL(ctx, tenantID, id); u != "" {
		meta["console_url"] = u
	}
	if pending != nil {
		meta["pending_request"] = toFindingRequest(pending, actingUser(ctx))
	}
	// The names of the moves can be the organization's own words.
	return untrustedResult(map[string]any{"transitions": transitions}, meta), nil
}

// blockRequestPending is why a request is not possible now: one waits for its
// decision already.
const blockRequestPending = "request_pending"

// pendingRequest is the request of a finding that waits for its decision, or
// nil. The caller has read the finding.
func (h *MCPHandler) pendingRequest(ctx context.Context, tenantID, id string) (*vulnerability.Approval, error) {
	if h.work.Approvals == nil {
		return nil, nil //nolint:nilnil // no requests on this server
	}
	list, err := h.work.Approvals.ListFindingApprovals(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	for _, a := range list {
		if a.Status == vulnerability.ApprovalStatusPending {
			return a, nil
		}
	}
	return nil, nil //nolint:nilnil // none waits
}

// findingMoves are the status changes the caller may make of a finding they
// already read.
func (h *MCPHandler) findingMoves(ctx context.Context, tenantID, id string) ([]findinglifecycle.Decision, vulnerability.FindingStatus, error) {
	has := func(p permission.Permission) bool { return middleware.HasPermission(ctx, string(p)) }
	moves, status, err := h.findings.ListFindingTransitions(ctx, tenantID, id, actingUser(ctx), finding.TransitionPermissions{
		Status: has(permission.FindingsStatus), Verify: has(permission.FindingsVerify), FixApply: has(permission.FindingsFixApply),
		Triage: has(permission.FindingsTriage), Write: has(permission.FindingsWrite) || has(permission.FindingsRequest), Approve: has(permission.FindingsApprove),
	})
	if err != nil {
		return nil, "", err
	}
	pending, err := h.pendingRequest(ctx, tenantID, id)
	if err != nil {
		return nil, "", err
	}
	if pending != nil {
		// One request at a time: the others wait for its decision.
		for i := range moves {
			if m := &moves[i]; m.Mode == vulnerability.TransitionRequest {
				m.Allowed = false
				m.Blocked = append(m.Blocked, vulnerability.TransitionBlock{Code: blockRequestPending})
			}
		}
	}
	sayWhoLacks(ctx, moves)
	return moves, status, nil
}

// toolExposureChains returns exposure chains narrowed to the key owner's data
// scope: a chain is returned when its target is an asset the key owner may
// see, and steps they may not see come back as hidden steps without id, name
// or type. Gated by attack_surface:paths:read.
func (h *MCPHandler) toolExposureChains(ctx context.Context, tenantID string, _ json.RawMessage) (any, error) {
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{"invalid tenant"}
	}
	chains, err := h.surface.ExposureChainsForCaller(ctx, tid)
	if err != nil {
		return nil, err
	}
	if chains == nil {
		chains = &attack.ExposureChainResult{Chains: []attack.ExposureChain{}}
	}
	direct, multi := 0, 0
	for _, c := range chains.Chains {
		if c.Length == 0 {
			direct++
		} else {
			multi++
		}
	}
	meta := map[string]any{
		"summary": map[string]any{
			"total_chains": chains.Summary.TotalChains, "targets_at_risk": chains.Summary.TargetsAtRisk,
			"entry_points": chains.Summary.EntryPoints, "has_relationship_data": chains.Summary.HasRelationshipData,
			"directly_exposed_shown": direct, "multi_hop_chains_shown": multi, "shown": len(chains.Chains),
		},
		"length_note": "length is the number of hops from the entry point to the target; 0 means the target " +
			"is itself exposed to the internet (it is its own entry point).",
		"proof_note": "Every chain is a possible path, not a proven one (proof: possible): it is built from " +
			"asset relationships and open findings, and no check has shown an attacker can follow it.",
	}
	if !chains.Summary.HasRelationshipData {
		meta["relationship_note"] = "No relationships between assets that a path can follow are recorded, so no multi-hop path can be " +
			"built: every chain is a directly exposed asset."
	} else if multi == 0 {
		meta["relationship_note"] = "Asset relationships exist, but none links an entry point to another asset " +
			"with open KEV or critical findings: every chain shown is a directly exposed asset."
	}
	return untrustedResult(map[string]any{"chains": chains.Chains}, meta), nil
}

// toolListRemediationGroups lists remediation groups over the key owner's
// data scope (GroupService.ListGroups resolves it from the request). Gated by
// findings:read.
func (h *MCPHandler) toolListRemediationGroups(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a struct {
		Page  int `json:"page"`
		Limit int `json:"limit"`
	}
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, toolInputError{"invalid tenant"}
	}
	groups, err := h.groups.ListGroups(ctx, tid)
	if err != nil {
		return nil, err
	}
	page, limit := pageOf(a.Page, a.Limit)
	lo := min((page-1)*limit, len(groups))
	hi := min(lo+limit, len(groups))
	return untrustedResult(map[string]any{"groups": shownGroups(groups[lo:hi])}, pageMeta(pagination.Pagination{Page: page, PerPage: limit}, int64(len(groups)))), nil
}

// shownGroups are groups without the keyed hash of a secret, which its group is
// named by. The slice of the service stays as it is.
func shownGroups(groups []remediationdom.Group) []remediationdom.Group {
	const rotate = remediationdom.KindRotate + ":secret"
	out := slices.Clone(groups)
	for i, g := range out {
		if strings.HasPrefix(g.Key, rotate) {
			out[i].Key, out[i].Title = rotate, findingdetails.SecretTitle(g.Title)
		}
	}
	return out
}

type assetListArgs struct {
	Exposure    string `json:"exposure"`
	Criticality string `json:"criticality"`
	Search      string `json:"search"`
	Page        int    `json:"page"`
	Limit       int    `json:"limit"`
}

func (h *MCPHandler) toolListAssets(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	var a assetListArgs
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	page, limit := pageOf(a.Page, a.Limit)

	in := asset.ListAssetsInput{
		TenantID:     tenantID,
		ActingUserID: actingUser(ctx),    // confine to the caller's data scope
		IsAdmin:      callerIsAdmin(ctx), // never for a key or a narrow connection
		Search:       a.Search,
		Sort:         "-risk_score", // riskiest first
		Page:         page,
		PerPage:      limit,
	}
	if a.Exposure != "" {
		in.Exposures = []string{a.Exposure}
	}
	if a.Criticality != "" {
		in.Criticalities = []string{a.Criticality}
	}
	res, err := h.assets.ListAssets(ctx, in)
	if err != nil {
		return nil, err
	}
	out := make([]mcpAssetDTO, 0, len(res.Data))
	for _, as := range res.Data {
		out = append(out, toAssetDTO(as))
	}
	meta := pageMeta(pagination.Pagination{Page: page, PerPage: limit}, res.Total)
	h.noteScope(ctx, tenantID, meta)
	return untrustedResult(map[string]any{"assets": out}, meta), nil
}

// toolCompliancePosture is an intentionally TENANT-WIDE aggregate: framework /
// control posture is a tenant-level rollup with no per-user data-scope variant
// (GetComplianceStats). Gated by the compliance:frameworks:read scope.
func (h *MCPHandler) toolCompliancePosture(ctx context.Context, tenantID string, _ json.RawMessage) (any, error) {
	return h.compliance.GetComplianceStats(ctx, tenantID)
}

// The scope notice (docs/architecture/mcp-authorization.md, "Data scope"):
// an MCP connection reads only the assets its person's groups and scope
// rules grant, unless the person allowed it to read all organization data
// at consent. Assets are granted through owner groups, so a person whose
// role reads everything in the web console can see far fewer assets over
// MCP. Every asset and finding tool says so in one line instead of
// returning data that looks like a small or empty organization.

// mcpScopeNoticeEmpty is the notice for a reader who may not see the
// organization's total: it never names it.
const mcpScopeNoticeEmpty = "You can see 0 assets: none is assigned to a group you belong to, so asset and " +
	"finding results are empty or partial for this connection (findings assigned to you still show). " +
	"Ask an owner to add you to a group that owns assets."

// mcpScopeNoticePartial is the notice for a person whose role reads all
// organization data in the web console: they may see the total there.
const mcpScopeNoticePartial = "You can see %d of %d assets; the rest are not assigned to a group you belong to."

// noteScope adds scope_notice to meta when the connection reads on its
// person's own scope rows and those leave assets out. It is best effort: a
// lookup failure leaves the result as it is. The visible count reads the
// asset list as the same caller. The organization's total is read, as a
// count only, when the person holds a full-data role (they see it in the
// web console) and the connection may read assets; anyone else is told
// only that their scope covers nothing. It returns the visible count, and
// whether it was made. A connection that reads less than its person may also
// says so (narrowNotice).
func (h *MCPHandler) noteScope(ctx context.Context, tenantID string, meta map[string]any) (int64, bool) {
	if h.assets == nil || !middleware.ReadsOnOwnScope(ctx) {
		return 0, false
	}
	visible, ok := h.visibleAssets(ctx, tenantID)
	if !ok {
		return 0, false
	}
	narrow := h.narrowNotice(ctx, tenantID)
	total, ok := h.orgAssetTotal(ctx, tenantID, actingUser(ctx))
	switch {
	case ok && visible < total:
		meta["scope_notice"] = strings.TrimSpace(fmt.Sprintf(mcpScopeNoticePartial, visible, total) + " " + narrow)
	case ok:
	case narrow != "":
		meta["scope_notice"] = narrow
	case visible == 0:
		meta["scope_notice"] = mcpScopeNoticeEmpty
	}
	return visible, true
}

// visibleAssets counts the assets the caller sees, with the read and the
// rights of list_assets; false when the count failed.
func (h *MCPHandler) visibleAssets(ctx context.Context, tenantID string) (int64, bool) {
	res, err := h.assets.ListAssets(ctx, asset.ListAssetsInput{
		TenantID: tenantID, ActingUserID: actingUser(ctx), IsAdmin: callerIsAdmin(ctx), Page: 1, PerPage: 1,
	})
	if err != nil {
		return 0, false
	}
	return res.Total, true
}

// orgAssetTotal is the number of assets the person sees in the web console
// with their full-data role (every asset but private program assets hidden
// from them), and true; false when they hold no such role, the connection
// may not read assets, or a lookup fails. It is a count, never rows.
func (h *MCPHandler) orgAssetTotal(ctx context.Context, tenantID, user string) (int64, bool) {
	if h.roles == nil || user == "" || !middleware.HasPermission(ctx, string(permission.AssetsRead)) {
		return 0, false
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return 0, false
	}
	full, err := h.roles.HoldsFullDataRole(ctx, tid, user)
	if err != nil || !full {
		return 0, false
	}
	// IsAdmin here is the full-data view the person has in the console
	// (unrestricted, private program assets still hidden), used for a count.
	all, err := h.assets.ListAssets(ctx, asset.ListAssetsInput{
		TenantID: tenantID, ActingUserID: user, IsAdmin: true, Page: 1, PerPage: 1,
	})
	if err != nil {
		return 0, false
	}
	return all.Total, true
}
