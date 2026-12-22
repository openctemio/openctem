package routes

// The switch "Ticket moves, finding follows" over the real routes, handler,
// repositories and a migrated database
// (docs/specs/jira-changes-without-webhook.md).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/jira"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

func newTicketSyncServer(t *testing.T) *policyHarness {
	t.Helper()
	h := newPolicyHarness(t)
	pg := &postgres.DB{DB: h.db}
	tm := handler.NewTicketMappingHandler(nil, nil, logger.NewNop())
	tm.SetTicketSync(postgres.NewTicketingSyncSettingsRepository(pg), postgres.NewJiraChangeRepository(pg))
	pass := Middleware(func(next http.Handler) http.Handler { return next })
	// The callers have just signed in, so step-up passes.
	prevStepUp := stepUpChecker
	stepUpChecker = recentAuthFunc(time.Now)
	t.Cleanup(func() { stepUpChecker = prevStepUp })
	auth := Middleware(func(next http.Handler) http.Handler {
		return h.auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), middleware.SessionIDKey, "ts-session")))
		}))
	})
	router := infrahttp.NewChiRouter()
	registerIntegrationRoutes(router, handler.NewIntegrationHandler(nil, validator.New(), logger.NewNop()), nil, nil, auth, nil, pass, nil, nil, tm, nil)
	h.srv = httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(h.srv.Close)
	return h
}

func TestTicketSync_SwitchAuthzAndTenant_DB(t *testing.T) {
	h := newTicketSyncServer(t)
	pathA := "/api/v1/integrations/" + h.intA.String() + "/ticket-sync"
	pathB := "/api/v1/integrations/" + h.intB.String() + "/ticket-sync"
	read := []permission.Permission{permission.IntegrationsRead}
	on := `{"finding_follows_ticket":true}`

	for _, c := range []struct {
		method string
		perms  []permission.Permission
		path   string
		body   string
		want   int
	}{
		{http.MethodGet, read, pathA, "", http.StatusForbidden},
		{http.MethodPut, read, pathA, on, http.StatusForbidden},
		{http.MethodGet, tcpManage, pathB, "", http.StatusNotFound},
		{http.MethodPut, tcpManage, pathB, on, http.StatusNotFound},
		{http.MethodPut, tcpManage, pathA, `{"read_every_seconds":5}`, http.StatusBadRequest}, // not a setting
	} {
		if st, body := h.do(c.method, c.perms, c.path, c.body); st != c.want {
			t.Fatalf("%s %s = %d (%s), want %d", c.method, c.path, st, body, c.want)
		}
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM ticketing_sync_settings WHERE integration_id IN ($1, $2)`, h.intA.String(), h.intB.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a refused request stored %d rows (%v)", n, err)
	}

	get := func(method, body string) (out handler.TicketSyncResponse) {
		t.Helper()
		st, raw := h.do(method, tcpManage, pathA, body)
		if st != http.StatusOK {
			t.Fatalf("%s = %d (%s)", method, st, raw)
		}
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if r := get(http.MethodGet, ""); r.FindingFollowsTicket || r.ChangesFromJira.State != jira.ChangesOff {
		t.Fatalf("no row = %+v, want off", r)
	}
	if r := get(http.MethodPut, `{}`); r.FindingFollowsTicket {
		t.Fatal("a missing field changed the switch")
	}
	if r := get(http.MethodPut, on); !r.FindingFollowsTicket || r.ChangesFromJira.State != jira.ChangesWaiting || r.ChangesFromJira.ReadEverySeconds != 120 {
		t.Fatalf("on without a linked ticket = %+v, want waiting", r)
	}
	if r := get(http.MethodPut, `{"finding_follows_ticket":false}`); r.FindingFollowsTicket || r.ChangesFromJira.State != jira.ChangesOff {
		t.Fatalf("off = %+v", r)
	}
}

// Off: a signed message is answered, changes nothing and is remembered.
// Saving or replacing a secret turns the switch on.
func TestTicketSync_WebhookSecretAndIgnoredMessage_DB(t *testing.T) {
	j := newJiraInbound(t)
	ctx := context.Background()
	repo := postgres.NewTicketingSyncSettingsRepository(j.db)
	changes := postgres.NewJiraChangeRepository(j.db)
	j.svc.SetJiraWebhookSwitch(repo)
	j.sync.SetChangeStore(changes)
	follows := func() bool {
		t.Helper()
		st, err := repo.Get(ctx, j.tenantA, j.jiraA)
		if err != nil {
			t.Fatal(err)
		}
		return st.FindingFollowsTicket
	}
	if err := j.svc.ReplaceJiraWebhookSecret(ctx, j.tenantA, j.jiraA, "a-chosen-secret-123"); err != nil || !follows() {
		t.Fatalf("a first secret must turn the switch on (%v)", err)
	}
	if err := repo.SetFindingFollowsTicket(ctx, j.tenantA, j.jiraA, false, nil); err != nil {
		t.Fatal(err)
	}
	asset, finding := shared.NewID(), shared.NewID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'ts', 'host')`, []any{asset.String(), j.tenantA.String()}},
		{`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status)
			VALUES ($1::uuid, $2, $3, 'sca', 't', 'm', 'high', $1::text, 'new')`, []any{finding.String(), j.tenantA.String(), asset.String()}},
		{`INSERT INTO ticket_links (tenant_id, integration_id, finding_id, external_id, external_key, project_key, url, source)
			VALUES ($1, $2, $3, '10001', 'OPS-1', 'OPS', 'https://x.atlassian.net/browse/OPS-1', 'platform')`,
			[]any{j.tenantA.String(), j.jiraA.String(), finding.String()}},
	} {
		if _, err := j.db.ExecContext(ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	send := func(secret string, ts time.Time) {
		t.Helper()
		body := strings.Replace(jiraBody(ts), `"issue":{"key":"OPS-1"}`,
			`"issue":{"id":"10001","key":"OPS-1"},"changelog":{"id":"77","items":[{"field":"status","toString":"Done"}]}`, 1)
		if code := j.send(j.jiraA.String(), hubSign(secret, body), "", body); code != http.StatusOK {
			t.Fatalf("message = %d, want 200", code)
		}
	}
	send("a-chosen-secret-123", time.Now())
	st, err := changes.State(ctx, j.tenantA, j.jiraA)
	if err != nil || st.LastIgnoredMessageAt == nil || j.repo.calls != 0 {
		t.Fatalf("switch off: %+v %v, %d lookups", st, err, j.repo.calls)
	}
	if got := jira.DescribeChanges(*st, time.Now()); got.State != jira.ChangesOff || got.LastIgnoredMessageAt == nil {
		t.Fatalf("the console must be able to say it: %+v", got)
	}
	secret, err := j.svc.RotateJiraWebhookSecret(ctx, j.tenantA, j.jiraA)
	if err != nil || !follows() {
		t.Fatalf("a new secret must turn the switch on (%v)", err)
	}
	send(secret, time.Now().Add(time.Second))
	if j.repo.calls == 0 {
		t.Fatal("switch on: the message was not applied")
	}
	if handled, _ := changes.Handled(ctx, j.tenantA, j.jiraA, "10001"); len(handled) != 1 || handled[0].ID != "77" {
		t.Fatalf("handled = %+v", handled)
	}
}

// The switches for what goes to Jira sit beside the one for what comes back:
// each request changes only what it names.
func TestTicketSync_OutboundSwitches_DB(t *testing.T) {
	h := newTicketSyncServer(t)
	path := "/api/v1/integrations/" + h.intA.String() + "/ticket-sync"
	put := func(body string) (out handler.TicketSyncResponse) {
		t.Helper()
		st, raw := h.do(http.MethodPut, tcpManage, path, body)
		if st != http.StatusOK {
			t.Fatalf("PUT %s = %d (%s)", body, st, raw)
		}
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if r := put(`{}`); r.TicketFollowsFinding || r.TicketFollowsUnmapped || r.CheckResultComments {
		t.Fatalf("a new connection = %+v, want all off", r)
	}
	put(`{"finding_follows_ticket":true}`)
	if r := put(`{"ticket_follows_finding":true}`); !r.TicketFollowsFinding || !r.TicketFollowsUnmapped || r.CheckResultComments || !r.FindingFollowsTicket {
		t.Fatalf("turned on = %+v", r)
	}
	if r := put(`{"check_result_comments":true,"finding_follows_ticket":false}`); !r.TicketFollowsFinding || !r.CheckResultComments || r.FindingFollowsTicket {
		t.Fatalf("two at once = %+v", r)
	}
	if r := put(`{"ticket_follows_finding":false}`); r.TicketFollowsFinding || !r.CheckResultComments {
		t.Fatalf("turned off = %+v", r)
	}
	read := []permission.Permission{permission.IntegrationsRead}
	if st, _ := h.do(http.MethodPut, read, path, `{"ticket_follows_finding":true}`); st != http.StatusForbidden {
		t.Fatalf("without integrations:manage = %d, want 403", st)
	}
	other := "/api/v1/integrations/" + h.intB.String() + "/ticket-sync"
	if st, _ := h.do(http.MethodPut, tcpManage, other, `{"ticket_follows_finding":true}`); st != http.StatusNotFound {
		t.Fatalf("another organization's connection = %d, want 404", st)
	}
	var n int
	if err := h.db.QueryRowContext(context.Background(), `SELECT count(*) FROM ticketing_sync_settings WHERE integration_id = $1`, h.intB.String()).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a refused request stored %d rows (%v)", n, err)
	}
}
