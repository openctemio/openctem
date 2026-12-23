package routes

// Whether a connection works, over the real routes, handler, repositories and
// a migrated database (docs/specs/ticketing-connection-page.md).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/jira"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func TestTicketingStatus_ReaderManagerAndTenant_DB(t *testing.T) {
	h := newPolicyHarness(t)
	h.exec(`UPDATE integrations SET config = '{"ticketing":{"project_key":"SEC","routing":[{"project_key":"ops"}]}}', last_sync_at = now() WHERE id = $1`, h.intA.String())
	mapping := shared.NewID()
	h.exec(`INSERT INTO ticket_mapping_profiles (id, tenant_id, integration_id, object_kind, project_key, issue_type_id, issue_type, name, published_version)
		VALUES ($1, $2, $3, 'finding', 'PAY', '1', 'Bug', 'm', 1)`, mapping.String(), h.tenantA.String(), h.intA.String())
	h.exec(`INSERT INTO ticket_mapping_versions (profile_id, tenant_id, version, state, spec) VALUES ($1, $2, 1, 'published', '{"minimization":"title_only"}')`,
		mapping.String(), h.tenantA.String())
	h.exec(`INSERT INTO ticket_create_holds (tenant_id, integration_id, finding_id, reason) VALUES ($1, $2, $3, 'create_failed')`,
		h.tenantA.String(), h.intA.String(), h.inScope.String())
	// The newest ticket belongs to a finding outside the member's data scope.
	h.exec(`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_key, project_key, url, source, created_at)
		VALUES ($1, $2, $3, 'SEC-77', 'SEC', 'https://jira.example.com/browse/SEC-77', 'platform', now() - interval '1 hour')`,
		h.tenantA.String(), h.intA.String(), h.outOfScope.String())
	h.exec(`UPDATE integrations SET name = 'THEIRS' WHERE id = $1`, h.intB.String())

	pg := &postgres.DB{DB: h.db}
	tm := handler.NewTicketMappingHandler(nil, nil, logger.NewNop())
	tm.SetConnectionStatus(jira.NewStatusService(postgres.NewConnectionStatusRepository(pg), nil))
	pass := Middleware(func(next http.Handler) http.Handler { return next })
	router := infrahttp.NewChiRouter()
	registerIntegrationRoutes(router, handler.NewIntegrationHandler(nil, validator.New(), logger.NewNop()), nil, nil, Middleware(h.auth), nil, pass, nil, nil, tm, nil)
	h.srv = httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(h.srv.Close)

	const list = "/api/v1/integrations/ticketing-status"
	one := func(id shared.ID) string { return "/api/v1/integrations/" + id.String() + "/ticketing-status" }
	read := []permission.Permission{permission.IntegrationsRead}
	problem := func(perms []permission.Permission) jira.StatusLine {
		t.Helper()
		status, body := h.do(http.MethodGet, perms, one(h.intA), "")
		var s jira.ConnectionStatus
		if err := json.Unmarshal([]byte(body), &s); status != http.StatusOK || err != nil {
			t.Fatalf("GET = %d %s (%v)", status, body, err)
		}
		var got []string
		for _, p := range s.Projects {
			got = append(got, p.ProjectKey+" "+p.Level)
		}
		if g := strings.Join(got, ", "); g != "OPS full, PAY title_only, SEC full" {
			t.Errorf("projects = %s", g)
		}
		if s.State != jira.StateNeedsAttention || s.CheckDue {
			t.Errorf("state %s, check due %v", s.State, s.CheckDue)
		}
		return s.Lines[len(s.Lines)-1]
	}
	// A reader learns that something waits, not how much of it.
	if l := problem(read); l.Code != "waiting" || l.Waiting != 0 {
		t.Errorf("reader sees %+v", l)
	}
	if l := problem(tcpManage); l.Waiting != 1 {
		t.Errorf("manager sees %+v", l)
	}
	if status, body := h.do(http.MethodGet, read, list, ""); status != http.StatusOK || strings.Contains(body, h.intB.String()) || strings.Contains(body, "THEIRS") ||
		!strings.Contains(body, h.intA.String()) || strings.Contains(body, `"waiting":1`) {
		t.Errorf("list = %d %s", status, body)
	}
	// The last ticket: a reader learns when, and only a manager which one.
	for _, p := range []string{list, one(h.intA)} {
		if _, body := h.do(http.MethodGet, read, p, ""); strings.Contains(body, "SEC-77") || strings.Contains(body, "/browse/") ||
			!strings.Contains(body, `"id":"last_ticket","result":"good","code":"created","at":"`) {
			t.Errorf("%s names the ticket to a reader, or hides its time: %s", p, body)
		}
		if _, body := h.do(http.MethodGet, tcpManage, p, ""); !strings.Contains(body, `"ticket_key":"SEC-77"`) || !strings.Contains(body, "/browse/SEC-77") {
			t.Errorf("%s does not name the ticket to a manager: %s", p, body)
		}
	}
	for name, id := range map[string]shared.ID{"another organization": h.intB, "unknown": shared.NewID()} {
		if status, _ := h.do(http.MethodGet, tcpManage, one(id), ""); status != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", name, status)
		}
	}
	for _, p := range []string{list, one(h.intA)} {
		if status, _ := h.do(http.MethodGet, []permission.Permission{permission.FindingsRead}, p, ""); status != http.StatusForbidden {
			t.Errorf("%s without integrations:read = %d, want 403", p, status)
		}
	}
}
