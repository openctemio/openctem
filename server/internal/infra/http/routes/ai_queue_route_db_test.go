package routes

// The AI work queue through the real router and tables
// (docs/specs/ai-work-queue.md): who may cancel, pause and look, another
// organization's requests, and the audit rows.

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestAIQueueRoutes_WhoMayDoWhat_DB(t *testing.T) {
	var q *postgres.AIWorkQueue
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		q = postgres.NewAIWorkQueue(db)
		svc := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, nil, config.AITriageConfig{}, log)
		svc.SetDataScope(reachScopes(db))
		svc.SetAISettingsRepository(postgres.NewTenantAISettingsRepository(db))
		svc.SetAuditService(auditapp.NewAuditService(postgres.NewAuditRepository(db), log))
		svc.SetQueue(q, func() {})
		hs.AITriage = handler.NewAITriageHandler(svc, log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	finding, asset := h.scopedFinding(org)
	asks := []string{"findings:read", "findings:write", "ai_triage:read", "ai_triage:trigger"}
	person := func(role string, perms ...string) policyUser {
		u := h.member(org, role)
		h.grantCustomRole(&u, org, perms...)
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, u.id, org, asset)
		return u
	}
	a, b := person("member", asks...), person("member", asks...)
	settings := person("member", append(asks, "settings:read", "settings:write")...) // not an administrator
	reader := person("viewer", "findings:read", "ai_triage:read")                    // the member role may write
	admin, otherAdmin := h.member(org, "admin"), h.member(other, "admin")

	ask := func(u policyUser) {
		t.Helper()
		if _, err := q.Ask(t.Context(), shared.MustIDFromString(org), shared.MustIDFromString(u.id), []aitriagedom.QueueRequest{
			{Finding: shared.MustIDFromString(finding), Lane: aitriagedom.LanePress, Connection: "test:" + org}}); err != nil {
			t.Fatal(err)
		}
	}
	live := func(want int) {
		t.Helper()
		if n := h.count(`SELECT count(*) FROM ai_triage_results WHERE finding_id = $1 AND status = 'pending'`, finding); n != want {
			t.Fatalf("%d waiting, want %d", n, want)
		}
	}
	base := "/api/v1/findings/" + finding + "/ai-triage"
	const all, queue = "/api/v1/findings/ai-triage/requests", "/api/v1/organization/settings/ai/queue"

	ask(a)
	h.expect(b, http.MethodDelete, base+"/request", "", http.StatusNotFound)
	h.expect(otherAdmin, http.MethodDelete, base+"/request", "", http.StatusNotFound)
	h.expect(otherAdmin, http.MethodDelete, base+"/waiting", "", http.StatusNotFound)
	h.expect(reader, http.MethodDelete, base+"/request", "", http.StatusForbidden)
	h.expect(reader, http.MethodDelete, all, "", http.StatusForbidden)
	h.expect(settings, http.MethodDelete, base+"/waiting", "", http.StatusForbidden)
	live(1)
	h.expect(a, http.MethodDelete, base+"/request", "", http.StatusNoContent)
	live(0)

	ask(a)
	ask(b)
	if body := h.expect(a, http.MethodDelete, all, "", http.StatusOK); !strings.Contains(body, `"canceled":1`) {
		t.Fatal(body)
	}
	live(1) // b still waits
	h.expect(admin, http.MethodDelete, base+"/waiting", "", http.StatusNoContent)
	live(0)

	for _, u := range []policyUser{a, settings} {
		h.expect(u, http.MethodGet, queue, "", http.StatusForbidden)
		h.expect(u, http.MethodPut, queue, `{"paused":true}`, http.StatusForbidden)
	}
	h.expect(admin, http.MethodPut, queue, `{}`, http.StatusBadRequest)
	if body := h.expect(admin, http.MethodPut, queue, `{"paused":true}`, http.StatusOK); !strings.Contains(body, `"paused":true`) {
		t.Fatal(body)
	}
	if body := h.expect(otherAdmin, http.MethodGet, queue, "", http.StatusOK); !strings.Contains(body, `"paused":false`) {
		t.Fatal("another organization's pause is shown: " + body)
	}
	h.expect(admin, http.MethodPut, queue, `{"paused":true}`, http.StatusOK) // nothing changes, nothing audited
	h.expect(admin, http.MethodPut, queue, `{"paused":false}`, http.StatusOK)

	var got []string
	for _, r := range h.auditRows(org, "ai_triage.") {
		got = append(got, r.action+" "+r.actor)
	}
	want := []string{"ai_triage.canceled " + a.id, "ai_triage.canceled " + a.id, "ai_triage.canceled " + admin.id,
		"ai_triage.queue_paused " + admin.id, "ai_triage.queue_continued " + admin.id}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n := len(h.auditRows(other, "ai_triage.")); n != 0 {
		t.Fatalf("%d audit rows in the other organization", n)
	}
}

// noModel: how many calls the connection takes at once is not known, so one.
type noModel struct{}

func (noModel) CreateProviderForTenant(string, tenant.AISettings) (llm.Provider, error) {
	return nil, errors.New("no model")
}

// Everything a member and an administrator of one organization read about AI
// work, before and after another organization fills the platform's connection
// they share: no field changes except the time, and that comes in steps.
func TestAIQueueRoutes_OthersOnTheConnection_DB(t *testing.T) {
	var q *postgres.AIWorkQueue
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		q = postgres.NewAIWorkQueue(db)
		svc := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, noModel{}, config.AITriageConfig{}, log)
		svc.SetDataScope(reachScopes(db))
		svc.SetAISettingsRepository(postgres.NewTenantAISettingsRepository(db))
		svc.SetQueue(q, func() {})
		hs.AITriage = handler.NewAITriageHandler(svc, log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	finding, asset := h.scopedFinding(org)
	theirs, _ := h.scopedFinding(other)
	member, admin := h.member(org, "member"), h.member(org, "admin")
	h.grantCustomRole(&member, org, "findings:read", "ai_triage:read")
	h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, member.id, org, asset)
	// The connection has answered before, 20 seconds each.
	h.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, started_at, completed_at)
		SELECT $1, $2, 'manual', 'completed', 1, 'platform', now() - interval '20 seconds', now() FROM generate_series(1, 20)`, other, theirs)
	if _, err := q.Ask(t.Context(), shared.MustIDFromString(org), shared.MustIDFromString(member.id), []aitriagedom.QueueRequest{
		{Finding: shared.MustIDFromString(finding), Lane: aitriagedom.LaneChosen, Connection: "platform"}}); err != nil {
		t.Fatal(err)
	}

	about := regexp.MustCompile(`"about_seconds":(\d+)`)
	read := func() (all []string, seconds string) {
		t.Helper()
		of := h.expect(member, http.MethodGet, "/api/v1/findings/"+finding+"/ai-triage", "", http.StatusOK)
		m := about.FindStringSubmatch(of)
		if m == nil {
			t.Fatal("no time: " + of)
		}
		return []string{about.ReplaceAllString(of, "TIME"),
			h.expect(admin, http.MethodGet, "/api/v1/organization/settings/ai/queue", "", http.StatusOK),
			h.expect(admin, http.MethodGet, "/api/v1/findings/"+finding+"/ai-triage/history", "", http.StatusOK)}, m[1]
	}
	before, short := read()
	h.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, lane, connection, due_at, claimed_until, started_at)
		SELECT $1, $2, 'manual', CASE WHEN i <= 3 THEN 'processing' ELSE 'pending' END, 1 + i % 3, 'platform', now(),
		       CASE WHEN i <= 3 THEN now() + interval '1 hour' END, CASE WHEN i <= 3 THEN now() END FROM generate_series(1, 90) i`, other, theirs)
	after, long := read()
	if !slices.Equal(before, after) {
		t.Fatalf("another organization's work shows:\n%s\nbefore:\n%s", strings.Join(after, "\n"), strings.Join(before, "\n"))
	}
	if strings.Contains(after[0], `"ahead"`) {
		t.Fatal("nobody of the organization is before them: " + after[0])
	}
	if short != "60" || long != "1200" {
		t.Fatalf("the time went from %s to %s seconds, want the steps 60 and 1200", short, long)
	}
}

// docs/specs/ai-triage-failed-try.md: the last good answer stays readable after
// any number of failed runs, for the finding's organization only.
func TestAITriageRoute_LastAnswer_DB(t *testing.T) {
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		svc := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, nil, config.AITriageConfig{}, log)
		svc.SetDataScope(reachScopes(db))
		hs.AITriage = handler.NewAITriageHandler(svc, log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	finding, _ := h.scopedFinding(org)
	admin, otherAdmin := h.member(org, "admin"), h.member(other, "admin")
	path := "/api/v1/findings/" + finding + "/ai-triage"
	h.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, analysis_summary, created_at, completed_at)
		VALUES ($1, $2, 'manual', 'completed', 'older answer', now() - interval '3 days', now() - interval '3 days'),
		       ($1, $2, 'manual', 'completed', 'last good answer', now() - interval '2 days', now() - interval '2 days')`, org, finding)
	if body := h.expect(admin, http.MethodGet, path, "", http.StatusOK); !strings.Contains(body, "last good answer") || strings.Contains(body, "last_answer") {
		t.Fatal(body)
	}
	h.exec(`INSERT INTO ai_triage_results (tenant_id, finding_id, triage_type, status, error_message, created_at, completed_at)
		SELECT $1, $2, 'manual', 'failed', 'provider_auth_failed', now() - i * interval '1 minute', now() FROM generate_series(1, 30) i`, org, finding)
	body := h.expect(admin, http.MethodGet, path, "", http.StatusOK)
	for _, want := range []string{`"status":"failed"`, `"error_code":"provider_auth_failed"`, `"last_answer":{`, "last good answer"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s in %s", want, body)
		}
	}
	if strings.Contains(body, "older answer") {
		t.Error("an older answer than the last: " + body)
	}
	if body := h.expect(otherAdmin, http.MethodGet, path, "", http.StatusOK); strings.Contains(body, "answer") || strings.Contains(body, "failed") {
		t.Error("another organization reads it: " + body)
	}
}
