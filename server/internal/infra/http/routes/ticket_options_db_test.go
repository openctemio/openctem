package routes

// The options of a finding's ticket over the real routes, data scope guard,
// repositories and a migrated database (docs/specs/ticket-options.md).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/jira"
	"github.com/openctemio/openctem/server/internal/app/ticketing"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	infrajira "github.com/openctemio/openctem/server/internal/infra/jira"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func TestTicketOptions_ScopeAndPermission_DB(t *testing.T) {
	h := newPolicyHarness(t)
	h.exec(`UPDATE integrations SET base_url = 'https://a.example.com', config = '{"ticketing":{"project_key":"SEC"}}' WHERE id = $1`, h.intA.String())
	h.exec(`UPDATE integrations SET base_url = 'https://b.example.com', config = '{"ticketing":{"project_key":"THEIRS"}}' WHERE id = $1`, h.intB.String())
	pg, log := &postgres.DB{DB: h.db}, logger.NewNop()
	intgs := postgres.NewIntegrationRepository(pg)
	svc := jira.NewSyncService(postgres.NewFindingRepository(pg), h.pt, log)
	svc.SetMappingResolver(infrajira.NewIntegrationClientResolver(intgs, nil, log))
	svc.SetLinkStore(postgres.NewTicketLinkRepository(pg))
	svc.SetEgressGate(ticketing.NewEgressGate(nil, nil))
	jh := handler.NewJiraWebhookHandler(svc, validator.New(), log)
	jh.SetTicketOptions(jira.NewOptionsService(svc, intgs, jira.NewPolicyGate(svc, h.repo, intgs, log), nil))
	router := infrahttp.NewChiRouter()
	registerVulnerabilityRoutes(router, nil, nil, jh, nil, Middleware(h.auth), nil)
	h.srv = httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(h.srv.Close)

	write := []permission.Permission{permission.FindingsWrite}
	path := func(id string) string { return "/api/v1/findings/" + id + "/ticket-options" }

	// findings:write is enough: no right to read integrations is needed.
	status, body := h.do(http.MethodGet, write, path(h.inScope.String()), "")
	var o jira.TicketOptions
	if err := json.Unmarshal([]byte(body), &o); status != http.StatusOK || err != nil {
		t.Fatalf("GET = %d %s (%v)", status, body, err)
	}
	if o.Chosen == nil || o.Chosen.ProjectKey != "SEC" || len(o.Projects) != 1 || o.Sends == nil || !o.BelowPolicy {
		t.Fatalf("options = %+v", o)
	}
	if strings.Contains(body, "THEIRS") || strings.Contains(body, h.intB.String()) || strings.Contains(body, "b.example.com") {
		t.Fatalf("another organization's connection is named: %s", body)
	}
	if status, _ := h.do(http.MethodGet, []permission.Permission{permission.FindingsRead, permission.IntegrationsRead}, path(h.inScope.String()), ""); status != http.StatusForbidden {
		t.Errorf("without findings:write = %d, want 403", status)
	}
	for name, id := range map[string]string{"out of scope": h.outOfScope.String(), "another organization": h.other.String(), "malformed": "nope"} {
		if status, body := h.do(http.MethodGet, write, path(id), ""); status != http.StatusNotFound {
			t.Errorf("%s = %d %s, want 404", name, status, body)
		}
	}
	for name, q := range map[string]string{
		"a project no ticket goes to":       "?integration_id=" + h.intA.String() + "&project_key=HR",
		"another organization's connection": "?integration_id=" + h.intB.String() + "&project_key=THEIRS",
	} {
		if status, body := h.do(http.MethodGet, write, path(h.inScope.String())+q, ""); status != http.StatusBadRequest {
			t.Errorf("%s = %d %s, want 400", name, status, body)
		}
	}
	status, body = h.do(http.MethodGet, write, path(h.pentestFinding.String()), "")
	if status != http.StatusOK || !strings.Contains(body, `"refusal":"pentest_campaign_route_only"`) || strings.Contains(body, "SEC") {
		t.Errorf("pentest finding = %d %s, want the reason and no project", status, body)
	}
}
