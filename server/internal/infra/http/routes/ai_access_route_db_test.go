package routes

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	aiaccessapp "github.com/openctemio/openctem/server/internal/app/aiaccess"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	"github.com/openctemio/openctem/server/pkg/domain/role"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/tools/lint/openapicontract"
)

// everybody is a list of who can use AI with everybody on it, for the tests of
// what somebody who can use AI may do.
type everybody struct{ aiaccess.Repository }

func (everybody) LevelOf(context.Context, shared.ID, shared.ID) (aiaccess.Held, error) {
	return aiaccess.Held{Level: aiaccess.Work}, nil
}

func everybodyUsesAI() *handler.AIAccessHandler {
	return handler.NewAIAccessHandler(aiaccessapp.NewService(everybody{}, nil, logger.NewNop()), logger.NewNop())
}

// letEverybodyUseAI is everybodyUsesAI for tests that register some routes by
// themselves.
func letEverybodyUseAI(t *testing.T) {
	t.Helper()
	saved := aiAccess
	aiAccess = everybodyUsesAI().Gate()
	t.Cleanup(func() { aiAccess = saved })
}

// asksAI are the requests that make the AI work, so they need their person on the
// list of who can use AI. asksNoAI are the other changes under the AI's paths,
// with the reason. A new one belongs in one of them.
var (
	asksAI = []string{
		"POST /api/v1/findings/{id}/ai-triage",
		"POST /api/v1/findings/ai-triage",
		"POST /api/v1/findings/ai-triage/bulk",
		"POST /api/v1/findings/{id}/ai/analyze",
		"POST /api/v1/findings/ai-checks",
		"PATCH /api/v1/findings/ai-checks/{id}",
		"POST /api/v1/findings/ai-checks/{id}/start",
		"POST /api/v1/findings/ai-checks/{id}/run",
		"POST /api/v1/findings/ai-checks/{id}/reactivate",
		"POST /api/v1/findings/ai-checks/{id}/claim",
		"POST /api/v1/findings/ai-checks/{id}/trial/additions",
		"POST /api/v1/assistant/conversations",
		"POST /api/v1/assistant/conversations/{id}/messages",
	}
	asksNoAI = map[string]string{
		"POST /api/v1/mcp":                                                 "asked in its own chain: TestMCPRoute_NeedsAIAccess",
		"PUT /api/v1/findings/{id}/ai-triage/look":                         "a person looked at an answer",
		"POST /api/v1/findings/ai-checks/{id}/suspend":                     "stops work",
		"POST /api/v1/findings/ai-checks/{id}/cancel":                      "stops work",
		"POST /api/v1/findings/ai-checks/{id}/visits":                      "a person opened answers",
		"POST /api/v1/findings/ai-checks/{id}/judgements/{finding_id}":     "a person's own answer",
		"POST /api/v1/findings/ai-checks/{id}/answer-groups/{key}/preview": "a person's own decision",
		"POST /api/v1/findings/ai-checks/{id}/answer-groups/{key}/apply":   "a person's own decision",
		"POST /api/v1/assistant/conversations/{id}/cancel":                 "stops an answer",
	}
	aiPath = regexp.MustCompile(`^/api/v1/(findings/.*ai[-/]|assistant|mcp$)`)
)

func TestAIAccess_EveryRouteIsDecided(t *testing.T) {
	listed, err := openapicontract.Routes(".")
	require.NoError(t, err)
	found := map[string]bool{}
	for op := range listed {
		if aiPath.MatchString(op.Path) && op.Method != http.MethodGet && op.Method != http.MethodDelete {
			found[op.Method+" "+op.Path] = true
		}
	}
	known := map[string]bool{}
	know := func(route string) { // the list does not keep the names of parameters
		method, path, _ := strings.Cut(route, " ")
		known[method+" "+openapicontract.NormalizePath(path)] = true
	}
	for _, r := range asksAI {
		know(r)
	}
	for r := range asksNoAI {
		know(r)
	}
	for r := range found {
		require.True(t, known[r], "%s: does it make the AI work? Add requireAI and put it into asksAI, or into asksNoAI with the reason", r)
	}
	for r := range known {
		require.True(t, found[r], "%s is no route any more", r)
	}
}

func TestAIAccessRoutes_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		auditSvc := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		access := aiaccessapp.NewService(postgres.NewAIAccessRepository(db), auditSvc, log)
		hs.AIAccess = handler.NewAIAccessHandler(access, log)
		triage := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, nil, config.AITriageConfig{}, log)
		triage.SetDataScope(reachScopes(db))
		hs.AITriage = handler.NewAITriageHandler(triage, log)
		hs.AITriage.SetAccess(access)
		hs.AICheck, hs.AIAnalysis, hs.Assistant = &handler.AICheckHandler{}, &handler.AIAnalysisHandler{}, &handler.AssistantHandler{}
		hs.Assistant.SetAnswers(struct{ handler.AssistantAnswers }{}, &handler.MCPHandler{})
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	owner, admin, member, stranger := h.member(org, "owner"), h.member(org, "admin"), h.member(org, "member"), h.member(other, "admin")
	const settings, own = "/api/v1/organization/settings/ai/access", "/api/v1/me/ai-access"
	finding, _ := h.scopedFinding(org)

	// Nobody yet: owners and administrators are refused as everybody else, on
	// every route that makes the AI work, before anything else is looked at.
	for _, r := range asksAI {
		method, path, _ := strings.Cut(r, " ")
		for _, u := range []policyUser{owner, admin} {
			require.Contains(t, h.expect(u, method, strings.ReplaceAll(path, "{id}", finding), `{}`, http.StatusForbidden), "AI_ACCESS_REQUIRED", r)
		}
	}
	require.JSONEq(t, `{"role":"none","can_change":true}`, h.expect(owner, http.MethodGet, own, "", http.StatusOK))
	var mine handler.AIAccessOwn
	require.NoError(t, json.Unmarshal([]byte(h.expect(member, http.MethodGet, own, "", http.StatusOK)), &mine))
	require.Equal(t, handler.AIAccessOwn{Role: "none", Ask: []string{"Authz policy IT", "Authz policy IT"}}, mine)

	// The setup, which also comes with the session, says it too.
	const setup = "/api/v1/findings/ai-triage/config"
	require.Contains(t, h.expect(owner, http.MethodGet, setup, "", http.StatusOK), `"your_role":"none"`)

	list := func(query string) (out handler.AIAccessList) {
		t.Helper()
		require.NoError(t, json.Unmarshal([]byte(h.expect(admin, http.MethodGet, settings+query, "", http.StatusOK)), &out))
		return out
	}
	give := func(role string, ids ...string) string {
		who := make([]handler.AIAccessSubject, len(ids))
		for i, id := range ids {
			who[i] = handler.AIAccessSubject{Kind: "person", ID: id}
		}
		b, err := json.Marshal(handler.AIAccessChangeRequest{Role: role, Entries: who})
		require.NoError(t, err)
		return string(b)
	}
	require.Empty(t, list("").Data)

	// Who used AI lately and cannot now; nobody of another organization.
	const recent = settings + "/recent-users"
	lately := func(u policyUser) (ids []string) {
		t.Helper()
		var out handler.AIAccessRecentUsers
		require.NoError(t, json.Unmarshal([]byte(h.expect(u, http.MethodGet, recent, "", http.StatusOK)), &out))
		for _, p := range out.Data {
			ids = append(ids, p.ID)
		}
		return ids
	}
	require.Empty(t, lately(admin))
	for who, days := range map[string]int{member.id: 3, owner.id: 1, admin.id: 40} {
		h.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, requested_by, requested_at)
			VALUES ($1, $2, 'manual', 'completed', $3, now() - make_interval(days => $4))`, org, finding, who, days)
	}
	require.Equal(t, []string{owner.id, member.id}, lately(admin), "the last first; not who used it long ago")
	require.Empty(t, lately(stranger))
	h.expect(member, http.MethodGet, recent, "", http.StatusForbidden)

	// Who is missing, of the organization of the caller only.
	const missing = settings + "/not-listed"
	notListed := func(u policyUser, query string) (out handler.AIAccessNotListed) {
		t.Helper()
		require.NoError(t, json.Unmarshal([]byte(h.expect(u, http.MethodGet, missing+query, "", http.StatusOK)), &out))
		return out
	}
	require.Equal(t, 3, notListed(admin, "").Total)
	require.Nil(t, notListed(admin, "").Holders)
	require.Equal(t, 1, notListed(stranger, "").Total)
	ofRole := notListed(admin, "?role="+role.MemberRoleID.String())
	require.Equal(t, 1, *ofRole.Holders)
	require.Equal(t, []string{member.id}, []string{ofRole.Data[0].ID})
	h.expect(member, http.MethodGet, missing, "", http.StatusForbidden)
	h.expect(admin, http.MethodGet, missing+"?role=x", "", http.StatusBadRequest)

	// Who may not: a member, on the list or not, and another organization, which
	// cannot name people of this one either.
	for range 2 {
		h.expect(member, http.MethodGet, settings, "", http.StatusForbidden)
		h.expect(member, http.MethodPatch, settings, give("work", member.id), http.StatusForbidden)
		h.expect(admin, http.MethodPatch, settings, give("use", member.id), http.StatusOK)
	}
	h.expect(stranger, http.MethodPatch, settings, give("none", member.id), http.StatusNotFound)
	h.expect(stranger, http.MethodPatch, settings, give("use", stranger.id, member.id), http.StatusNotFound)
	require.JSONEq(t, `{"role":"none","can_change":true}`, h.expect(stranger, http.MethodGet, own, "", http.StatusOK), "all or none")
	require.Contains(t, h.expect(member, http.MethodGet, own, "", http.StatusOK), `"role":"use"`)
	require.Equal(t, []string{owner.id}, lately(admin), "who has it is not proposed")
	require.Equal(t, 1, list("").People)
	require.Equal(t, "Authz policy IT", list("").Data[0].AddedBy)
	require.WithinDuration(t, time.Now(), *list("").Data[0].AddedAt, time.Minute)

	for _, bad := range []string{`{}`, `{"role":"all"}`, give("use"), give("use", "no-id"), `{"role":"use","entries":[{"kind":"key","id":"` + member.id + `"}]}`} {
		h.expect(admin, http.MethodPatch, settings, bad, http.StatusBadRequest)
	}
	h.expect(admin, http.MethodPatch, settings, give("use", uuid.NewString()), http.StatusNotFound)

	// The administrator adds themselves, is let through, and may take the last
	// person off and come back: nobody is locked out.
	ask := "/api/v1/findings/" + finding + "/ai-triage"
	h.expect(admin, http.MethodPatch, settings, give("use", admin.id), http.StatusOK)
	_, body := h.do(admin, http.MethodPost, ask, `{}`)
	require.NotContains(t, body, "AI_ACCESS_REQUIRED")
	h.expect(admin, http.MethodPatch, settings, give("none", admin.id, member.id), http.StatusOK)
	require.Empty(t, list("").Data)
	require.Contains(t, h.expect(admin, http.MethodPost, ask, `{}`, http.StatusForbidden), "AI_ACCESS_REQUIRED", "from the next request on")
	h.expect(admin, http.MethodPatch, settings, give("use", admin.id), http.StatusOK)
	h.expect(admin, http.MethodPatch, settings, give("none", admin.id), http.StatusOK)

	// 860 at once: quick, one audit entry each, and "all that the search finds"
	// only while it finds as many as were confirmed.
	many := make([]string, 860)
	for i := range many {
		many[i] = uuid.NewString()
	}
	all := "{" + strings.Join(many, ",") + "}"
	h.exec(`INSERT INTO users (id, email, name) SELECT u, 'authzpol-' || u || '@it.test', 'Many ' || u FROM unnest($1::uuid[]) u`, all)
	t.Cleanup(func() {
		_, _ = h.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = ANY($1::uuid[])`, all)
	})
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) SELECT u, $2, 'viewer' FROM unnest($1::uuid[]) u`, all, org)
	before := h.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1`, org)
	begin := time.Now()
	require.JSONEq(t, `{"changed":860}`, h.expect(admin, http.MethodPatch, settings, give("use", many...), http.StatusOK))
	t.Logf("860 given AI in %s", time.Since(begin).Round(time.Millisecond))
	require.Less(t, time.Since(begin), 20*time.Second)
	require.Equal(t, before+860, h.count(`SELECT count(*) FROM audit_logs WHERE tenant_id = $1`, org))
	page := list("?search=many&per_page=50&page=2")
	require.Equal(t, []int{50, 860, 860}, []int{len(page.Data), page.Total, page.People})
	matching := func(n int) string {
		return fmt.Sprintf(`{"role":"none","matching":{"search":"many"},"expected":%d}`, n)
	}
	moved := h.expect(admin, http.MethodPatch, settings, matching(859), http.StatusConflict)
	require.Contains(t, moved, "AI_ACCESS_COUNT_CHANGED")
	require.Contains(t, moved, `"found":860`)
	require.Equal(t, 860, list("").Total)
	// The picker finds the same people, with what they have, and nobody of another
	// organization.
	const pick = settings + "/candidates"
	var found handler.AIAccessCandidates
	require.NoError(t, json.Unmarshal([]byte(h.expect(admin, http.MethodGet, pick+"?search=many", "", http.StatusOK)), &found))
	require.Equal(t, []any{50, 860, "use"}, []any{len(found.Data), found.Total, found.Data[0].Role})
	require.NoError(t, json.Unmarshal([]byte(h.expect(stranger, http.MethodGet, pick, "", http.StatusOK)), &found))
	require.Equal(t, []any{1, stranger.id, "none"}, []any{found.Total, found.Data[0].ID, found.Data[0].Role})
	require.Equal(t, "work", list("").May)
	h.expect(member, http.MethodGet, pick, "", http.StatusForbidden)
	require.JSONEq(t, `{"changed":860}`, h.expect(admin, http.MethodPatch, settings, matching(860), http.StatusOK))
	require.Zero(t, list("").People)
}
