package routes

// Which settings an AI answer used, through the real router
// (docs/specs/ai-answer-settings.md).

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/openctemio/openctem/server/internal/app/aitriage"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func TestAnswerSettings_Routes_DB(t *testing.T) {
	var (
		q       *postgres.AIWorkQueue
		answers *postgres.AIAnswers
	)
	changeAuditExtraHandlers = func(hs *Handlers, db *postgres.DB) {
		log := logger.NewNop()
		q, answers = postgres.NewAIWorkQueue(db), postgres.NewAIAnswers(db)
		svc := aitriage.NewAITriageService(postgres.NewAITriageRepository(db), postgres.NewFindingRepository(db),
			postgres.NewTenantRepository(db), nil, nil, config.AITriageConfig{}, log)
		svc.SetAISettingsRepository(postgres.NewTenantAISettingsRepository(db))
		svc.SetQueue(q, func() {})
		svc.SetAnswers(answers)
		svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
			return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
		}, log))
		hs.AITriage = handler.NewAITriageHandler(svc, log)
	}
	t.Cleanup(func() { changeAuditExtraHandlers = nil })
	h := newChangeAuditHarness(t)
	org, other := h.tenant(), h.tenant()
	finding, asset := h.scopedFinding(org)
	person := func(perms ...string) policyUser {
		u := h.member(org, "viewer")
		// Only the given permissions: the viewer role holds ai_triage:read too.
		h.exec(`DELETE FROM user_roles WHERE user_id = $1 AND tenant_id = $2`, u.id, org)
		h.grantCustomRole(&u, org, perms...)
		return u
	}
	opens := func(u policyUser) policyUser {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id) VALUES ($1, $2, $3)`, u.id, org, asset)
		return u
	}
	giver := opens(person("findings:read", "findings:write", "ai_triage:read", "ai_triage:trigger"))
	h.exec(`UPDATE users SET name = 'Lan' WHERE id = $1`, giver.id)

	tenant := shared.MustIDFromString(org)
	run, err := q.Ask(t.Context(), tenant, shared.MustIDFromString(giver.id), []aitriagedom.QueueRequest{{Finding: shared.MustIDFromString(finding),
		Lane: aitriagedom.LanePress, Connection: "test:" + org}})
	require.NoError(t, err)
	id := run[0].Run.String()
	require.NoError(t, answers.KeepSent(t.Context(), tenant, run[0].Run,
		aitriagedom.Settings{Product: "v1", Provider: "p", Model: "m1", Ceiling: "internal", Masked: []string{"hosts"}}))
	h.exec(`UPDATE ai_triage_results SET status = 'completed', completed_at = now(), severity_assessment = 'low',
		metadata = metadata || '{"input_hash":"digest","answer":"{\"verdict\":\"real\"}"}' WHERE id = $1`, id)

	base := "/api/v1/findings/" + finding + "/ai-triage"
	pages := []string{"", "/history", "/" + id}
	fields := func(u policyUser, page string) map[string]any {
		t.Helper()
		body := h.expect(u, http.MethodGet, base+page, "", http.StatusOK)
		require.NotContains(t, body, "digest", page)
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(body), &out))
		if list, ok := out["data"].([]any); ok {
			require.Len(t, list, 1)
			out = list[0].(map[string]any)
		}
		return out
	}
	full, reader := opens(person("findings:read", "ai_triage:read")), opens(person("findings:read"))
	check := func(givenBy map[string]any) {
		t.Helper()
		for _, page := range pages {
			for u, seesSettings := range map[*policyUser]bool{&full: true, &reader: false} {
				got := fields(*u, page)
				require.Equal(t, givenBy, got["given_by"], page)
				if seesSettings {
					require.Equal(t, map[string]any{"product": "v1", "provider": "p", "model": "m1", "ceiling": "internal", "masked": []any{"hosts"}}, got["settings"], page)
				} else {
					require.NotContains(t, got, "settings", page)
				}
			}
		}
	}
	check(map[string]any{"id": giver.id, "name": "Lan"})

	// Who may not open the finding learns nothing, in this organization or another.
	for _, u := range []policyUser{person("findings:read", "ai_triage:read"), h.member(other, "admin")} {
		require.JSONEq(t, `{"data":null}`, h.expect(u, http.MethodGet, base, "", http.StatusOK))
		h.expect(u, http.MethodGet, base+"/"+id, "", http.StatusNotFound)
	}

	h.exec(`DELETE FROM users WHERE id = $1`, giver.id)
	check(map[string]any{"name": "Lan"})
}
