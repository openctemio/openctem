package routes

// One's own AI questions and the look at an answer through the real router
// (docs/specs/ai-question-results.md).

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	findingapp "github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func TestAIQuestionRoutes_DB(t *testing.T) {
	var q *postgres.AIWorkQueue
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		q = postgres.NewAIWorkQueue(db)
		svc := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, nil, config.AITriageConfig{}, log)
		svc.SetAISettingsRepository(postgres.NewTenantAISettingsRepository(db))
		svc.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		svc.SetQueue(q, func() {})
		svc.SetAnswers(postgres.NewAIAnswers(db))
		svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
			return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
		}, log))
		hs.AITriage = handler.NewAITriageHandler(svc, log)
		hs.Vulnerability = handler.NewVulnerabilityHandler(findingapp.NewVulnerabilityService(
			postgres.NewVulnerabilityRepository(db), postgres.NewFindingRepository(db), log), validator.New(), log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	finding, asset := h.scopedFinding(org)
	private, _ := h.scopedFinding(org)
	h.exec(`UPDATE findings SET asset_id = $2, source = 'pentest', status = 'confirmed' WHERE id = $1`, private, asset)
	person := func(perms ...string) policyUser {
		u := h.member(org, "viewer")
		// Only the custom role: the built-in viewer reads findings and AI by itself.
		h.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, u.id, org)
		h.grantCustomRole(&u, org, perms...)
		return u
	}
	opens := func(u policyUser) policyUser {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, u.id, org, asset)
		return u
	}
	asks := []string{"findings:read", "findings:write", "ai_triage:read", "ai_triage:trigger"}
	a, b, outside := opens(person(asks...)), opens(person(asks...)), person(asks...)
	reader := opens(person("findings:read")) // a custom role that knows nothing of AI
	stranger := h.member(other, "admin")

	answer := func(u policyUser, f string) string {
		t.Helper()
		run, err := q.Ask(t.Context(), shared.MustIDFromString(org), shared.MustIDFromString(u.id), []aitriagedom.QueueRequest{
			{Finding: shared.MustIDFromString(f), Lane: aitriagedom.LanePress, Connection: "test:" + org}})
		require.NoError(t, err)
		h.exec(`UPDATE ai_triage_results SET status = 'completed', completed_at = now(), severity_assessment = 'low',
			metadata = '{"input_hash":"h","answer":"{\"verdict\":\"real\"}"}' WHERE id = $1`, run[0].Run.String())
		return run[0].Run.String()
	}
	const mine = "/api/v1/findings/ai-triage/requests"
	list := func(u policyUser, query string) (out handler.AIWorkList) {
		t.Helper()
		require.NoError(t, json.Unmarshal([]byte(h.expect(u, http.MethodGet, mine+query, "", http.StatusOK)), &out))
		return out
	}
	old := answer(a, finding)
	answer(a, private) // a pentest finding of a campaign they are no member of
	run := answer(outside, finding)

	got := list(a, "")
	require.Len(t, got.Data, 1)
	require.Equal(t, 1, got.Total)
	require.Equal(t, handler.AIWorkCounts{NeedsLook: 1}, got.Counts)
	it := got.Data[0]
	require.Equal(t, []any{"question", run, "differs_scanner", true, 1, finding, "m", "high", "low"},
		[]any{it.Kind, it.ID, it.State, it.NeedsLook, it.Findings, it.Finding.ID, it.Finding.Title, it.Finding.Severity, it.SuggestedSeverity})
	require.Empty(t, list(a, "?group=working").Data)
	require.Len(t, list(a, "?search=M").Data, 1)
	require.Zero(t, list(a, "?search=100%25").Counts, "the words, not a pattern")
	h.expect(a, http.MethodGet, mine+"?search="+strings.Repeat("a", 201), "", http.StatusBadRequest)
	require.Empty(t, list(b, "").Data, "a colleague's question")
	require.Empty(t, list(outside, "").Data, "the finding is not theirs any more")
	require.Zero(t, list(outside, "").Counts)
	require.Empty(t, list(stranger, "").Data)
	h.expect(a, http.MethodGet, mine+"?group=everything", "", http.StatusBadRequest)

	base := "/api/v1/findings/" + finding + "/ai-triage"
	// Whoever may open the finding reads the answer, with any role; nobody else.
	for name, u := range map[string]policyUser{"owner": h.member(org, "owner"), "administrator": h.member(org, "admin"),
		"member": opens(h.member(org, "member")), "viewer": opens(h.member(org, "viewer")), "custom role": reader} {
		for _, p := range []string{"", "/history", "/" + run} {
			require.Contains(t, h.expect(u, http.MethodGet, base+p, "", http.StatusOK), run, name)
		}
	}
	for _, u := range []policyUser{outside, stranger, h.member(org, "member")} {
		// As a finding the AI has never seen.
		require.JSONEq(t, `{"data":null}`, h.expect(u, http.MethodGet, base, "", http.StatusOK))
		h.expect(u, http.MethodGet, base+"/"+run, "", http.StatusNotFound)
	}
	// The history too answers as for a finding that does not exist: 404 to who has
	// a data scope, an empty list to an administrator of another organization.
	unknown := "/api/v1/findings/" + shared.NewID().String() + "/ai-triage"
	for _, c := range []struct {
		u      policyUser
		status int
	}{{outside, http.StatusNotFound}, {stranger, http.StatusOK}} {
		there := h.expect(c.u, http.MethodGet, base+"/history", "", c.status)
		require.Equal(t, h.expect(c.u, http.MethodGet, unknown+"/history", "", c.status), there)
		require.NotContains(t, there, run)
	}
	h.expect(opens(person("assets:read")), http.MethodGet, base, "", http.StatusForbidden)
	look := func(id string) string { return `{"answer_id":"` + id + `"}` }
	h.expect(a, http.MethodPut, base+"/look", "", http.StatusBadRequest)
	h.expect(reader, http.MethodPut, base+"/look", look(run), http.StatusForbidden)
	h.expect(stranger, http.MethodPut, base+"/look", look(run), http.StatusNotFound)
	h.expect(outside, http.MethodPut, base+"/look", look(run), http.StatusNotFound)
	h.expect(a, http.MethodPut, base+"/look", look(shared.NewID().String()), http.StatusNotFound)
	h.expect(a, http.MethodPut, base+"/look", look("no-id"), http.StatusNotFound)
	require.Contains(t, h.expect(a, http.MethodPut, base+"/look", look(old), http.StatusConflict), "AI_ANSWER_REPLACED")
	privateRun := answer(b, private)
	h.expect(b, http.MethodPut, "/api/v1/findings/"+private+"/ai-triage/look", look(privateRun), http.StatusNotFound)
	require.Zero(t, h.count(`SELECT count(*) FROM ai_answer_looks WHERE tenant_id = $1`, org))

	require.Contains(t, h.expect(b, http.MethodPut, base+"/look", look(run), http.StatusOK), b.id)
	require.Contains(t, h.expect(a, http.MethodPut, base+"/look", look(run), http.StatusOK), b.id, "the first look counts")
	require.Equal(t, "looked", list(a, "").Data[0].State)
	var latest handler.TriageResultResponse
	require.NoError(t, json.Unmarshal([]byte(h.expect(a, http.MethodGet, base, "", http.StatusOK)), &latest))
	require.Equal(t, "looked", latest.State)
	require.False(t, latest.NeedsLook)
	require.Equal(t, b.id, latest.Look.By)
	require.Equal(t, outside.id, latest.GivenBy.ID, "whose AI it is, also when they may not open it any more")
	require.Equal(t, 1, h.count(`SELECT count(*) FROM findings WHERE id = $1 AND severity = 'high' AND status = 'new' AND severity_overridden_at IS NULL`, finding))
	// The client of a pentest reads the published finding and gets no word of the AI
	// about it; the team does.
	client, tester := person(asks...), person(asks...)
	campaign := shared.NewID().String()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, campaign, org)
	h.exec(`UPDATE findings SET pentest_campaign_id = $2 WHERE id = $1`, private, campaign)
	for u, role := range map[string]string{client.id: "client", tester.id: "tester"} {
		h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, $4)`, org, campaign, u, role)
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, u, org, asset)
	}
	answer(client, private)
	last := answer(tester, private)
	of := "/api/v1/findings/" + private
	h.expect(client, http.MethodGet, of, "", http.StatusOK)
	require.JSONEq(t, `{"data":null}`, h.expect(client, http.MethodGet, of+"/ai-triage", "", http.StatusOK))
	for _, p := range []string{"/history", "/" + last} {
		h.expect(client, http.MethodGet, of+"/ai-triage"+p, "", http.StatusNotFound)
		h.expect(tester, http.MethodGet, of+"/ai-triage"+p, "", http.StatusOK)
	}
	h.expect(client, http.MethodPut, of+"/ai-triage/look", look(last), http.StatusNotFound)
	require.Empty(t, list(client, "").Data)
	require.Zero(t, list(client, "").Counts)
	require.Len(t, list(tester, "").Data, 1)

	rows := h.auditRows(org, "ai_triage.answer_looked")
	require.Len(t, rows, 1)
	require.Equal(t, b.id, rows[0].actor)
}
