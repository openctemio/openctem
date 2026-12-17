package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	cirunapp "github.com/openctemio/openctem/server/internal/app/cirun"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
)

func newRuleSuggestionHarness(t *testing.T) *authzPolicyHarness {
	t.Helper()
	base := newAuthzPolicyHarness(t) // skips without a test database
	db := &postgres.DB{DB: base.db}
	log := logger.NewNop()
	ts := tenantapp.NewTenantService(postgres.NewTenantRepository(db), log)
	enforcer := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log)
	store := postgres.NewRuleSuggestionRepository(db)
	acl := postgres.NewAccessControlRepository(db)
	svc := rulesuggest.NewService(store, ts, acl)
	svc.SetMoreKinds(store, postgres.NewScanWindowPolicyRepository(db), postgres.NewSLAPolicyRepository(db), acl)
	svc.SetDecisionKinds(store, postgres.NewSuppressionRepository(db), postgres.NewScopeExclusionRepository(db))
	ciRepo := postgres.NewCIRunRepository(db)
	ci := cirunapp.NewService(cirunapp.Deps{Repo: ciRepo}, cirunapp.Config{}, log)
	ci.SetBuiltinVerdicts(ciRepo)
	svc.SetPipelineKinds(store, ci, postgres.NewIntegrationRepository(db))
	svc.SetContentKinds(store, postgres.NewTenantContentRuleRepository(db))
	svc.SetTicketingKinds(store)
	h := handler.NewRuleSuggestionHandler(svc, enforcer, log)
	cfg := &config.Config{}
	cfg.Auth.Provider = config.AuthProviderLocal
	router := infrahttp.NewChiRouter()
	Register(router, Handlers{RuleSuggestion: h}, cfg, log, AuthConfig{Provider: config.AuthProviderLocal, LocalValidator: base.gen},
		postgres.NewTenantRepository(db), tenantapp.NewUserService(postgres.NewUserRepository(db), log), nil, nil, nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)
	base.srv = srv
	return base
}

func suggestionIDs(t *testing.T, body string) []string {
	t.Helper()
	var res rulesuggest.Result
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	out := make([]string, 0, len(res.Suggestions))
	for _, s := range res.Suggestions {
		out = append(out, s.ID)
	}
	return out
}

// The suggestion routes: each needs its rule kind's read permission, reads
// only the caller's organization (another tenant's tags never appear, its
// team answers 404) and counts only the assets in a restricted member's
// data scope.
func TestRuleSuggestions_Routes_DB(t *testing.T) {
	h := newRuleSuggestionHarness(t)
	org, other := h.tenant(), h.tenant()
	admin := h.member(org, "admin")
	otherAdmin := h.member(other, "admin")
	reader := h.member(org, "member")
	// A member whose role holds scans:read only.
	h.tokenWith(&reader, org, string(permission.ScansRead))

	asset := func(tid, tag string) string {
		id := uuid.NewString()
		h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, tags) VALUES ($1, $2, $3, 'domain', ARRAY[$4]::text[])`,
			id, tid, "rs-"+id[:8]+".example.com", tag)
		return id
	}
	asset(org, "prod")
	asset(other, "live")
	team := uuid.NewString()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Payments', $3)`, team, org, "rs-"+team[:8])

	// Permission: each kind's read permission.
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/group-scope?group_id="+team, "", http.StatusForbidden)
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/license-policy", "", http.StatusForbidden)

	// The admin sees the organization's own production tag, never another's.
	got := strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/scan-approval", "", http.StatusOK)), ",")
	if !strings.Contains(got, "data.tag.prod") || strings.Contains(got, "data.tag.live") {
		t.Fatalf("admin scan-approval suggestions: %s", got)
	}
	got = strings.Join(suggestionIDs(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/scan-approval", "", http.StatusOK)), ",")
	if strings.Contains(got, "data.tag.prod") || !strings.Contains(got, "data.tag.live") {
		t.Fatalf("other organization's suggestions: %s", got)
	}

	// A restricted member with no scope row: templates only.
	got = strings.Join(suggestionIDs(t, h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/scan-approval", "", http.StatusOK)), ",")
	if strings.Contains(got, "data.") || !strings.Contains(got, "template.intrusive") {
		t.Fatalf("out-of-scope member: %s", got)
	}

	// Teams: own team works, another tenant's answers 404, a bad id 400.
	h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/group-scope?group_id="+team, "", http.StatusOK)
	h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/group-scope?group_id="+team, "", http.StatusNotFound)
	h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/group-scope?group_id=nope", "", http.StatusBadRequest)

	h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/license-policy", "", http.StatusOK)

	// Scan windows read with scans:read; SLA and assignment rules need
	// their own read permission.
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/scan-window", "", http.StatusOK)
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/sla-policy", "", http.StatusForbidden)
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/assignment", "", http.StatusForbidden)
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/scan-window", "", http.StatusOK)), ",")
	if !strings.Contains(got, "data.tag.prod") || strings.Contains(got, "data.tag.live") {
		t.Fatalf("admin scan-window suggestions: %s", got)
	}
	h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/sla-policy", "", http.StatusOK)
	h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/assignment", "", http.StatusOK)

	// Exceptions, priority rules and exclusions: their own read permission;
	// a decision of another organization never shows.
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/suppression", "", http.StatusForbidden)
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/priority", "", http.StatusForbidden)
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/scope-exclusion", "", http.StatusForbidden)
	repo := uuid.NewString()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'repository')`, repo, org, "rs-repo-"+repo[:8])
	for range 3 {
		id := uuid.NewString()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, severity, fingerprint, status, closure_reason)
			VALUES ($1, $2, $3, 'sast', 'semgrep', 'rs-noise', 'm', 'low', $4, 'false_positive', 'detection_error')`, id, org, repo, "fp-"+id)
	}
	notOurs := uuid.NewString()
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, $3, 'domain')`, notOurs, org, "rs-"+notOurs[:8]+".example.org")
	h.exec(`INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence, decided_by, decided_at) VALUES ($1, $2, 'rejected', 100, $3, now())`,
		notOurs, org, admin.id)
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/suppression", "", http.StatusOK)), ",")
	if got != "data.false_positive.semgrep.rs-noise" {
		t.Fatalf("admin suppression suggestions: %s", got)
	}
	if got = strings.Join(suggestionIDs(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/suppression", "", http.StatusOK)), ","); got != "" {
		t.Fatalf("other organization's suppression suggestions: %s", got)
	}
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/scope-exclusion", "", http.StatusOK)), ",")
	if got != "data.notOurs.rs-"+notOurs[:8]+".example.org" {
		t.Fatalf("admin exclusion suggestions: %s", got)
	}
	if got = strings.Join(suggestionIDs(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/scope-exclusion", "", http.StatusOK)), ","); got != "" {
		t.Fatalf("other organization's exclusion suggestions: %s", got)
	}
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/priority", "", http.StatusOK)), ",")
	if !strings.Contains(got, "template.kevCrownJewel") || strings.Contains(got, "data.") {
		t.Fatalf("admin priority suggestions: %s", got)
	}

	// CI gate: scans:ci:read; the built-in policy with no verdict on record
	// warns, so a repository with open critical findings gets a tighten.
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/ci-gate", "", http.StatusForbidden)
	crit := uuid.NewString()
	h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, rule_id, message, severity, fingerprint, status)
		VALUES ($1, $2, $3, 'sast', 'semgrep', 'rs-crit', 'm', 'critical', $4, 'new')`, crit, org, repo, "fp-"+crit)
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/ci-gate", "", http.StatusOK)), ",")
	if !strings.Contains(got, "data.repository."+repo) {
		t.Fatalf("admin ci-gate suggestions: %s", got)
	}
	if got = strings.Join(suggestionIDs(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/ci-gate", "", http.StatusOK)), ","); strings.Contains(got, repo) {
		t.Fatalf("other organization's ci-gate suggestions: %s", got)
	}

	// Ticket routing: integrations:read; another organization's integration
	// and a non-ticketing one answer 404; a bad id 400.
	jira, scm := uuid.NewString(), uuid.NewString()
	h.exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, auth_type, config)
		VALUES ($1, $2, $3, 'ticketing', 'jira', 'api_key', '{"ticketing":{"routing":[{"project_key":"SEC","match":{"severity":["critical","high"]}}]}}')`,
		jira, org, "rs-jira-"+jira[:8])
	h.exec(`INSERT INTO integrations (id, tenant_id, name, category, provider, auth_type) VALUES ($1, $2, $3, 'scm', 'github', 'api_key')`,
		scm, org, "rs-scm-"+scm[:8])
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/ticket-routing?integration_id="+jira, "", http.StatusForbidden)
	h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/ticket-routing?integration_id="+jira, "", http.StatusNotFound)
	h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/ticket-routing?integration_id="+scm, "", http.StatusNotFound)
	h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/ticket-routing?integration_id=nope", "", http.StatusBadRequest)
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/ticket-routing?integration_id="+jira, "", http.StatusOK)), ",")
	if strings.Contains(got, "urgent") || !strings.Contains(got, "template.external") {
		t.Fatalf("admin ticket-routing suggestions: %s", got)
	}
	// Detection rules: content packs read; another organization's internal
	// domain never shows.
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/content-rule", "", http.StatusForbidden)
	h.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, scope) VALUES ($1, $2, $3, 'subdomain', 'internal')`,
		uuid.NewString(), org, "app.c"+jira[:8]+".example.com")
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/content-rule", "", http.StatusOK)), ",")
	if !strings.Contains(got, "data.internalHost.c"+jira[:8]+".example.com") {
		t.Fatalf("admin content-rule suggestions: %s", got)
	}
	if got = strings.Join(suggestionIDs(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/content-rule", "", http.StatusOK)), ","); strings.Contains(got, "data.") {
		t.Fatalf("other organization's content-rule suggestions: %s", got)
	}
	// Ticket field mappings: integrations:read; the routed project SEC of
	// this organization's Jira integration, never in another's answer.
	h.expect(reader, http.MethodGet, "/api/v1/rule-suggestions/ticket-mapping", "", http.StatusForbidden)
	got = strings.Join(suggestionIDs(t, h.expect(admin, http.MethodGet, "/api/v1/rule-suggestions/ticket-mapping", "", http.StatusOK)), ",")
	if got != "data.project."+jira+"/SEC" {
		t.Fatalf("admin ticket-mapping suggestions: %s", got)
	}
	if got = strings.Join(suggestionIDs(t, h.expect(otherAdmin, http.MethodGet, "/api/v1/rule-suggestions/ticket-mapping", "", http.StatusOK)), ","); got != "" {
		t.Fatalf("other organization's ticket-mapping suggestions: %s", got)
	}
}
