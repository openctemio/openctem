package unit

import (
	"sort"
	"strings"
	"testing"
)

// A mutating route (POST, PUT, PATCH, DELETE) whose gate a holder of only
// `:read` permissions passes looks like a read in the generated route
// permission map and the authorization matrix. Such a route is either a
// mistake (it needs the least-privilege write permission) or a deliberate
// choice that the route gate alone does not show: the request changes nothing,
// it acts only on the caller's own record, or the handler checks a finer rule.
// inHandlerAuthz lists every deliberate one with the rule really applied, so
// the choice is visible and reviewed. TestWriteRoutesNeedWriteOrRegistry fails
// on a read-gated mutating route that is not listed, and on a listed route
// that is no longer read-gated or no longer exists, so the list only shrinks
// as routes get a write gate. Adding an entry is a security-sensitive change.
//
// Model: docs/architecture/authorization-matrix.md.

// authzKind says why a read gate is enough for a mutating route.
type authzKind string

const (
	// kindReadOnly: POST for a body-carrying read (search, preview, check,
	// dry run); nothing the caller can see changes.
	kindReadOnly authzKind = "read-only"
	// kindSelf: acts only on the caller's own record (a subscription, a
	// visit, an acceptance, leaving).
	kindSelf authzKind = "self"
	// kindInHandler: the handler or its service checks a finer rule (a write
	// permission, an ownership, a campaign role) before anything changes.
	kindInHandler authzKind = "in-handler"
)

type inHandlerAuthzEntry struct {
	kind authzKind
	// checked is the rule really applied; for kindReadOnly what is computed.
	checked string
}

// maxReadGatedWrites caps the registry: lower it when an entry goes, never
// raise it without a security review of the new entry.
const maxReadGatedWrites = 56

// inHandlerAuthz keys are "METHOD /path" as in the route permission map.
var inHandlerAuthz = map[string]inHandlerAuthzEntry{
	// In-handler checks.
	"PATCH /api/v1/campaigns/{id}/work-items/{wid}":                        {kindInHandler, "the job's assignee or a member of the assignee group may only move its state and result; every other change needs pentest:campaigns:write and the campaign lead, or findings:remediation:write and the right to edit the fix campaign (campaignjob.Service.Update)"},
	"POST /api/v1/ai/agents/{id}/attest":                                   {kindInHandler, "an accountable owner of the AI agent or an administrator (aianalysis.Service.Attest); step-up"},
	"POST /api/v1/ai/agents/{id}/suspend":                                  {kindInHandler, "an accountable owner of the AI agent or service_accounts:manage (aianalysis.Service.Pause)"},
	"POST /api/v1/assets/{id}/owner-confirmation":                          {kindInHandler, "a listed owner of the asset or assets:write, and the asset in the caller's data scope; owners never change"},
	"POST /api/v1/assets/owner-confirmation/bulk":                          {kindInHandler, "per asset: a listed owner or assets:write, in the caller's data scope; others skipped and counted"},
	"DELETE /api/v1/findings/{id}/watchers/{user_id}":                      {kindInHandler, "the caller removes themselves; removing someone else needs findings:assign"},
	"DELETE /api/v1/remediation/tasks/{task_id}/watchers/{user_id}":        {kindInHandler, "the caller removes themselves; removing someone else needs findings:remediation:write"},
	"DELETE /api/v1/findings/{id}/reviewer":                                {kindInHandler, "a person lets go of their own place; freeing somebody else's needs findings:verify, and findings:assign while that person can still check (reviewerPlan.step)"},
	"POST /api/v1/mcp-access/work-items/{id}/cancel":                       {kindInHandler, "the person who gave the work or an administrator; stopping never needs more than seeing findings"},
	"POST /api/v1/pentest/findings/{id}/comments":                          {kindInHandler, "a member of the finding's campaign, clients included (GetFindingWithScope)"},
	"PUT /api/v1/pentest/findings/{id}/comments/{comment_id}":              {kindInHandler, "a campaign member editing their own comment"},
	"DELETE /api/v1/pentest/findings/{id}/comments/{comment_id}":           {kindInHandler, "a campaign member deleting their own comment"},
	"POST /api/v1/pentest/findings/{id}/comments/{comment_id}/reactions":   {kindInHandler, "a campaign member on a comment they can read; rate limited"},
	"DELETE /api/v1/pentest/findings/{id}/comments/{comment_id}/reactions": {kindInHandler, "a campaign member removing their own reaction; rate limited"},
	"POST /api/v1/pentest/findings/{id}/request-retest":                    {kindInHandler, "the campaign lead, reviewer, client or owning tester, and only the move to fix applied"},
	"POST /api/v1/remediation/suggestions/{id}/approve":                    {kindInHandler, "findings:remediation:write, or else an asset owner accepting only their own join or task route"},
	"POST /api/v1/views":        {kindInHandler, "the read permission of the view's own page (saved view page registry); the caller becomes the owner"},
	"PUT /api/v1/views/{id}":    {kindInHandler, "the owner of the view, and the read permission of its page"},
	"DELETE /api/v1/views/{id}": {kindInHandler, "the owner of the view, and the read permission of its page"},

	// The caller's own record.
	"PUT /api/v1/findings/{id}/subscription":               {kindSelf, "the caller's own subscription to a finding they can see"},
	"PUT /api/v1/remediation/tasks/{task_id}/subscription": {kindSelf, "the caller's own subscription to a task they can see"},
	"POST /api/v1/findings/ai-checks/{id}/visits":          {kindSelf, "records that the caller opened an AI check they can see"},
	"POST /api/v1/me/dashboards/{id}/refresh":              {kindSelf, "recomputes the figures of the caller's own dashboard within their scope"},
	"POST /api/v1/organization/leave":                      {kindSelf, "the caller leaves the organization; step-up"},
	"POST /api/v1/organization/ownership-transfer/approve": {kindSelf, "only the member asked accepts (others get 404); step-up"},
	"POST /api/v1/organization/ownership-transfer/reject":  {kindSelf, "only the member asked declines (others get 404)"},
	"POST /api/v1/programs/{id}/attest":                    {kindSelf, "the caller's own acceptance of a program's terms; changes no authorization"},

	// Reads with a request body: nothing is saved.
	"POST /api/v1/assets/search":                                      {kindReadOnly, "asset search"},
	"POST /api/v1/assets/selection/preview":                           {kindReadOnly, "which assets a selection matches"},
	"POST /api/v1/assignment-rules/{id}/test":                         {kindReadOnly, "which findings a rule would match"},
	"POST /api/v1/easm/candidates/rules/preview":                      {kindReadOnly, "which candidates a rule would match"},
	"POST /api/v1/exploration/summary/refresh":                        {kindReadOnly, "recomputes the derived exploration figures, at most once a minute; no record changes"},
	"POST /api/v1/findings/search":                                    {kindReadOnly, "finding search"},
	"POST /api/v1/findings/transitions/preview":                       {kindReadOnly, "which status moves are allowed"},
	"POST /api/v1/groups/{groupId}/scope-rules/{ruleId}/preview":      {kindReadOnly, "which assets a scope rule would match"},
	"POST /api/v1/integrations/ticket-mappings/{mapping_id}/simulate": {kindReadOnly, "a transition path or inbound intent; changes nothing"},
	"POST /api/v1/integrations/ticket-mappings/{mapping_id}/suggest":  {kindReadOnly, "suggested mapping rows; nothing is saved"},
	"POST /api/v1/integrations/ticket-mappings/{mapping_id}/verify":   {kindReadOnly, "checks a mapping against the tracker; nothing is stored"},
	"POST /api/v1/me/dashboards/widget-preview":                       {kindReadOnly, "one widget computed in the caller's scope"},
	"POST /api/v1/priority-rules/dry-run":                             {kindReadOnly, "what a priority rule would change"},
	"POST /api/v1/query/explain":                                      {kindReadOnly, "query plan"},
	"POST /api/v1/query/from-filters":                                 {kindReadOnly, "filters translated into a query"},
	"POST /api/v1/query/parse":                                        {kindReadOnly, "query parse"},
	"POST /api/v1/query/run":                                          {kindReadOnly, "query run in the caller's scope"},
	"POST /api/v1/scan-profiles/{id}/evaluate-quality-gate":           {kindReadOnly, "a quality gate evaluated on given counts"},
	"POST /api/v1/scan-window-policies/preview":                       {kindReadOnly, "scan window policy preview"},
	"POST /api/v1/scan-windows/preview":                               {kindReadOnly, "scan window preview"},
	"POST /api/v1/scan-zones/preview":                                 {kindReadOnly, "scan zone routing preview"},
	"POST /api/v1/scanner-templates/validate":                         {kindReadOnly, "template validation"},
	"POST /api/v1/scans/schedule-preview":                             {kindReadOnly, "next run times of a schedule"},
	"POST /api/v1/scans/search":                                       {kindReadOnly, "scan search"},
	"POST /api/v1/scope/check":                                        {kindReadOnly, "whether targets are in scope; rate limited"},
	"POST /api/v1/scope/exclusions/bulk/preview":                      {kindReadOnly, "bulk exclusion preview"},
	"POST /api/v1/scope/targets/bulk/preview":                         {kindReadOnly, "bulk target preview; rate limited"},
	"POST /api/v1/sensors/{id}/tool-settings/{tool}/preview":          {kindReadOnly, "the tool settings a sensor would receive"},
	"POST /api/v1/threat-intel/enrich":                                {kindReadOnly, "EPSS and KEV data for given CVE ids"},
}

// readOnlyGate reports whether a holder of only `:read` permissions passes
// the gate: no role gate, at least one permission, every required permission
// a read, and a read in every any-of group.
func readOnlyGate(g routeGate) bool {
	if g.MinRole != "" || len(g.Permissions)+len(g.AnyOf) == 0 {
		return false
	}
	for _, p := range g.Permissions {
		if !strings.HasSuffix(p, ":read") {
			return false
		}
	}
	for _, grp := range g.AnyOf {
		read := false
		for _, p := range grp {
			read = read || strings.HasSuffix(p, ":read")
		}
		if !read {
			return false
		}
	}
	return true
}

// readGatedWriteViolations compares the mutating routes with the registry:
// unlisted read-gated routes, and listed routes that are not read-gated.
func readGatedWriteViolations(m map[string]routeGate, reg map[string]inHandlerAuthzEntry) (unlisted, stale []string) {
	for k, g := range m {
		if !readOnlyGate(g) {
			continue
		}
		if _, ok := reg[k]; !ok {
			unlisted = append(unlisted, k)
		}
	}
	for k := range reg {
		if g, ok := m[k]; !ok || !readOnlyGate(g) {
			stale = append(stale, k)
		}
	}
	sort.Strings(unlisted)
	sort.Strings(stale)
	return unlisted, stale
}

func TestWriteRoutesNeedWriteOrRegistry(t *testing.T) {
	m := buildRoutePermissionMap(t)
	unlisted, stale := readGatedWriteViolations(m, inHandlerAuthz)
	if len(unlisted) > 0 {
		t.Errorf("mutating routes a holder of only :read permissions passes, not in inHandlerAuthz; gate each with "+
			"its least-privilege write permission, or (only when it changes nothing, acts on the caller's own record, "+
			"or the handler checks a finer rule) register it with that rule:\n  %s", strings.Join(unlisted, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("inHandlerAuthz entries that are no longer read-gated mutating routes; delete them and lower "+
			"maxReadGatedWrites:\n  %s", strings.Join(stale, "\n  "))
	}
	if len(inHandlerAuthz) > maxReadGatedWrites {
		t.Errorf("inHandlerAuthz has %d entries, above the ceiling %d: the list only shrinks", len(inHandlerAuthz), maxReadGatedWrites)
	}
	for k, e := range inHandlerAuthz {
		switch e.kind {
		case kindReadOnly, kindSelf, kindInHandler:
		default:
			t.Errorf("%s: unknown kind %q", k, e.kind)
		}
		if strings.TrimSpace(e.checked) == "" {
			t.Errorf("%s: name the rule really applied", k)
		}
	}
}

// The predicate itself: a write behind a read gate is caught, a write gate,
// a role gate or a write among required permissions is not, and an any-of
// group counts as read when one of its permissions is a read.
func TestReadGatedWriteViolations(t *testing.T) {
	m := map[string]routeGate{
		"POST /a":   {Permissions: []string{"findings:read"}},
		"POST /b":   {Permissions: []string{"findings:write"}},
		"POST /c":   {Permissions: []string{"settings:read"}, MinRole: "admin"},
		"POST /d":   {Permissions: []string{"findings:read", "findings:status"}},
		"POST /e":   {AnyOf: [][]string{{"assets:read", "team:update"}}},
		"POST /f":   {AnyOf: [][]string{{"assets:write", "team:update"}}},
		"DELETE /g": {},
	}
	unlisted, stale := readGatedWriteViolations(m, map[string]inHandlerAuthzEntry{
		"POST /b":    {kindSelf, "x"},
		"POST /gone": {kindSelf, "x"},
	})
	if strings.Join(unlisted, ",") != "POST /a,POST /e" {
		t.Errorf("unlisted = %v, want [POST /a POST /e]", unlisted)
	}
	if strings.Join(stale, ",") != "POST /b,POST /gone" {
		t.Errorf("stale = %v, want [POST /b POST /gone]", stale)
	}
}
