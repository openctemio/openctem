package routes

// Campaign jobs (docs/architecture/campaigns.md): work of a campaign that needs
// no finding. A Test campaign follows the role in its team, a Fix campaign the
// remediation permissions. Whoever may not read a job gets the 404 of a
// campaign that does not exist.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	_ "github.com/lib/pq"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	campaignjobapp "github.com/openctemio/openctem/server/internal/app/campaignjob"
	"github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	apikeydom "github.com/openctemio/openctem/server/pkg/domain/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// jobKeys answers the API key check with one key.
type jobKeys struct {
	key   *apikeydom.APIKey
	perms []string
}

func (k *jobKeys) AuthenticateWithPermissions(context.Context, string, string) (*apikeydom.APIKey, []string, error) {
	if k.key == nil {
		return nil, nil, errors.New("no such key")
	}
	return k.key, k.perms, nil
}

type jobReply struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	State      string `json:"state"`
	Result     string `json:"result"`
	Conclusion string `json:"conclusion"`
	Version    int    `json:"version"`
}

func TestCampaignJobs_DB(t *testing.T) {
	url := testdb.URL()
	if url == "" {
		testdb.Skipf(t, "DATABASE_URL not set; skipping campaign jobs DB test")
	}
	db, err := sql.Open("postgres", url)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		testdb.Skipf(t, "cannot reach test DB: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	id := func() string { return shared.NewID().String() }
	tenantA, tenantB := id(), id()
	lead, tester, reviewer, observer, client := id(), id(), id(), id(), id()
	outsider, admin, reader, writer, foreign := id(), id(), id(), id(), id()
	users := []string{lead, tester, reviewer, observer, client, outsider, admin, reader, writer, foreign}
	// Rows stay: every run uses its own two organizations.
	for _, tid := range []string{tenantA, tenantB} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'cj', $2)`, tid, "cj-"+tid)
	}
	for _, u := range users {
		exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'cj')`, u, u+"@cj.test")
		tid, role := tenantA, "member"
		switch u {
		case admin:
			role = "admin"
		case foreign:
			tid = tenantB
		}
		exec(`INSERT INTO tenant_members (user_id, tenant_id, role, status) VALUES ($1, $2, $3, 'active')`, u, tid, role)
	}
	testCampaign, otherTest, fixCampaign := id(), id(), id()
	for _, c := range []string{testCampaign, otherTest} {
		exec(`INSERT INTO pentest_campaigns (id, tenant_id, name, status, type) VALUES ($1, $2, 'cj test', 'in_progress', 'pentest')`, c, tenantA)
	}
	exec(`INSERT INTO remediation_campaigns (id, tenant_id, name, status, type, created_by) VALUES ($1, $2, 'cj fix', 'active', 'fix', $3)`,
		fixCampaign, tenantA, writer)
	for u, role := range map[string]string{lead: "lead", tester: "tester", reviewer: "reviewer", observer: "observer", client: "client"} {
		exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, $4)`,
			tenantA, testCampaign, u, role)
	}

	pg := &postgres.DB{DB: db}
	psvc := compliance.NewPentestService(
		postgres.NewPentestCampaignRepository(pg), postgres.NewFindingRepository(pg),
		postgres.NewPentestRetestRepository(pg), postgres.NewPentestTemplateRepository(pg),
		postgres.NewPentestReportRepository(pg), logger.NewNop(),
	)
	psvc.SetCampaignMemberRepository(postgres.NewPentestCampaignMemberRepository(pg))
	fsvc := exposure.NewRemediationCampaignService(postgres.NewRemediationCampaignRepository(pg), logger.NewNop())
	ph := handler.NewPentestHandler(psvc, nil, validator.New(), logger.NewNop())
	fh := handler.NewRemediationCampaignHandler(fsvc, logger.NewNop())

	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c := r.Context()
			c = context.WithValue(c, middleware.UserIDKey, r.Header.Get("X-Test-User"))
			c = context.WithValue(c, middleware.TenantIDKey, r.Header.Get("X-Test-Tenant"))
			c = context.WithValue(c, middleware.IsAdminKey, r.Header.Get("X-Test-Admin") == "1")
			c = context.WithValue(c, middleware.PermissionsKey, strings.Split(r.Header.Get("X-Test-Perms"), ","))
			if p := r.Header.Get("X-Test-Provider"); p != "" {
				c = context.WithValue(c, middleware.AuthProviderKey, p)
			}
			next.ServeHTTP(w, r.WithContext(c))
		})
	}
	router := infrahttp.NewChiRouter()
	campaigns := handler.NewCampaignsHandler(ph, fh, campaignsModules{}, logger.NewNop())
	campaigns.SetJobs(campaignjobapp.NewService(postgres.NewCampaignJobRepository(pg), psvc, fsvc, nil),
		postgres.NewIdempotencyKeyRepository(pg))
	// The REST authenticator of the server: an API key is taken by the key
	// check, everything else by the session.
	keys := &jobKeys{}
	registerCampaignRoutes(router, campaigns, Middleware(middleware.NewAPIKeyAuth(keys, logger.NewNop()).OrJWT(auth)), nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)

	testRead := permission.PentestCampaignsRead.String()
	fixRead := permission.RemediationRead.String()
	fixAll := fixRead + "," + permission.RemediationWrite.String()
	// A member of a test campaign team; the team role decides what they may do.
	testMember := testRead + "," + permission.PentestCampaignsWrite.String()
	perms := map[string]string{reader: fixRead, writer: fixAll, admin: testRead + "," + fixAll, foreign: testRead + "," + fixAll}
	do := func(user, method, path string, body any, headers ...string) (int, []byte) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+"/api/v1/campaigns/"+path, rd)
		tid, p := tenantA, testMember
		if v, ok := perms[user]; ok {
			p = v
		}
		if user == foreign {
			tid = tenantB
		}
		req.Header.Set("X-Test-Tenant", tid)
		req.Header.Set("X-Test-User", user)
		req.Header.Set("X-Test-Perms", p)
		if user == admin {
			req.Header.Set("X-Test-Admin", "1")
		}
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	want := func(label string, code, expect int, body []byte) {
		t.Helper()
		if code != expect {
			t.Errorf("%s: got %d, want %d (%s)", label, code, expect, body)
		}
	}
	items := func(job map[string]any) map[string]any { return map[string]any{"items": []any{job}} }
	created := func(label, user, campaign string, job map[string]any, headers ...string) jobReply {
		t.Helper()
		code, body := do(user, http.MethodPost, campaign+"/work-items", items(job), headers...)
		want(label, code, http.StatusCreated, body)
		var p struct {
			Data []jobReply `json:"data"`
		}
		if err := json.Unmarshal(body, &p); err != nil || len(p.Data) != 1 {
			return jobReply{ID: id()}
		}
		return p.Data[0]
	}
	titles := func(label, user, campaign string) []string {
		t.Helper()
		code, body := do(user, http.MethodGet, campaign+"/work-items", nil)
		want(label, code, http.StatusOK, body)
		var p struct {
			Data []jobReply `json:"data"`
		}
		_ = json.Unmarshal(body, &p)
		out := []string{}
		for _, j := range p.Data {
			out = append(out, j.Title)
		}
		return out
	}

	// Test campaign: who creates, and for whom.
	job := created("lead creates", lead, testCampaign, map[string]any{"title": "Review sign-in", "assignee_user_id": tester})
	if job.State != "open" || job.Version != 1 {
		t.Errorf("new job: %+v", job)
	}
	created("tester adds own job", tester, testCampaign, map[string]any{"title": "Own note", "assignee_user_id": tester})
	code, body := do(tester, http.MethodPost, testCampaign+"/work-items", items(map[string]any{"title": "for another", "assignee_user_id": reviewer}))
	want("tester assigns another", code, http.StatusForbidden, body)
	code, body = do(observer, http.MethodPost, testCampaign+"/work-items", items(map[string]any{"title": "by observer"}))
	want("observer creates", code, http.StatusForbidden, body)
	for label, who := range map[string]string{"outsider": outsider, "observer": observer, "client": client} {
		code, body = do(lead, http.MethodPost, testCampaign+"/work-items", items(map[string]any{"title": "no", "assignee_user_id": who}))
		want("assign to "+label, code, http.StatusBadRequest, body)
	}

	// Who reads. A client and an outsider get the answer of a campaign that
	// does not exist, byte for byte, on the list and on one job.
	for _, who := range []string{lead, tester, reviewer, observer, admin} {
		if got := titles("team list", who, testCampaign); len(got) != 2 {
			t.Errorf("team list: %v", got)
		}
	}
	_, missing := do(outsider, http.MethodGet, id()+"/work-items", nil)
	for label, who := range map[string]string{"client": client, "outsider": outsider, "other organization": foreign} {
		code, body = do(who, http.MethodGet, testCampaign+"/work-items/"+job.ID, nil)
		want(label+" reads one", code, http.StatusNotFound, body)
		code, body = do(who, http.MethodGet, testCampaign+"/work-items", nil)
		want(label+" lists", code, http.StatusNotFound, body)
		if !bytes.Equal(body, missing) || !bytes.Contains(body, []byte("Campaign")) {
			t.Errorf("%s: %s is not the answer of a missing campaign %s", label, body, missing)
		}
	}
	code, body = do(lead, http.MethodGet, otherTest+"/work-items/"+job.ID, nil)
	want("job through another campaign", code, http.StatusNotFound, body)

	// Changes carry the version; done needs a result.
	path := testCampaign + "/work-items/" + job.ID
	patch := func(label, user string, expect int, fields map[string]any) jobReply {
		t.Helper()
		code, body := do(user, http.MethodPatch, path, fields)
		want(label, code, expect, body)
		var j jobReply
		_ = json.Unmarshal(body, &j)
		return j
	}
	patch("reviewer changes another's job", reviewer, http.StatusForbidden, map[string]any{"version": 1, "state": "in_progress"})
	patch("no version", tester, http.StatusBadRequest, map[string]any{"state": "in_progress"})
	patch("start", tester, http.StatusOK, map[string]any{"version": 1, "state": "in_progress"})
	patch("stale version", tester, http.StatusConflict, map[string]any{"version": 1, "state": "done", "result": "full"})
	patch("done without result", tester, http.StatusBadRequest, map[string]any{"version": 2, "state": "done"})
	patch("partial without conclusion", tester, http.StatusBadRequest, map[string]any{"version": 2, "state": "done", "result": "partial"})
	done := patch("done", tester, http.StatusOK, map[string]any{"version": 2, "state": "done", "result": "partial", "conclusion": "half"})
	if done.State != "done" || done.Result != "partial" {
		t.Errorf("done job: %+v", done)
	}
	patch("drop a done job", lead, http.StatusBadRequest, map[string]any{"version": 3, "state": "canceled", "state_note": "x"})
	again := patch("reopen", lead, http.StatusOK, map[string]any{"version": 3, "state": "in_progress"})
	if again.State != "in_progress" || again.Result != "" {
		t.Errorf("reopened job: %+v", again)
	}
	patch("drop without reason", lead, http.StatusBadRequest, map[string]any{"version": 4, "state": "canceled"})

	// The history keeps the result the reopen cleared.
	var kept int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM campaign_work_item_events
		WHERE tenant_id = $1 AND work_item_id = $2 AND data::text LIKE '%half%'`, tenantA, job.ID).Scan(&kept); err != nil || kept == 0 {
		t.Errorf("history lost the old conclusion: %d %v", kept, err)
	}

	// The same create sent twice makes one job.
	one := created("first send", lead, testCampaign, map[string]any{"title": "Once"}, "Idempotency-Key", "cj-key-1")
	code, body = do(lead, http.MethodPost, testCampaign+"/work-items", items(map[string]any{"title": "Once"}), "Idempotency-Key", "cj-key-1")
	if code != http.StatusCreated || !strings.Contains(string(body), one.ID) {
		t.Errorf("repeat: %d %s", code, body)
	}
	if got := titles("after repeat", lead, testCampaign); len(got) != 3 {
		t.Errorf("after repeat: %v", got)
	}

	// Fix campaign: remediation permissions.
	fixJob := created("writer creates", writer, fixCampaign, map[string]any{"title": "Write the report", "assignee_user_id": admin})
	code, body = do(reader, http.MethodPost, fixCampaign+"/work-items", items(map[string]any{"title": "by reader"}))
	want("reader creates", code, http.StatusForbidden, body)
	if got := titles("reader lists", reader, fixCampaign); len(got) != 1 {
		t.Errorf("reader lists: %v", got)
	}
	code, body = do(reader, http.MethodPatch, fixCampaign+"/work-items/"+fixJob.ID, map[string]any{"version": 1, "state": "in_progress"})
	want("reader changes", code, http.StatusForbidden, body)
	code, body = do(tester, http.MethodGet, fixCampaign+"/work-items", nil)
	want("no remediation read", code, http.StatusNotFound, body)

	// A read-only API key of the assignee reads their job and cannot move it,
	// although the route asks only to read the campaign.
	mine := created("job for the key's owner", writer, fixCampaign, map[string]any{"title": "Confirm the fix", "assignee_user_id": reader})
	key := apikeydom.NewAPIKey(shared.NewID(), shared.MustIDFromString(tenantA), "read only", "hash", "oct_test")
	owner := shared.MustIDFromString(reader)
	key.SetUserID(&owner)
	keys.key, keys.perms = key, []string{fixRead}
	viaKey := func(label, method string, expect int, body any) {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequestWithContext(ctx, method, srv.URL+"/api/v1/campaigns/"+fixCampaign+"/work-items/"+mine.ID, rd)
		req.Header.Set("Authorization", "Bearer oct_test")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		want(label, resp.StatusCode, expect, out)
	}
	viaKey("API key reads the job", http.MethodGet, http.StatusOK, nil)
	viaKey("API key starts the job", http.MethodPatch, http.StatusForbidden, map[string]any{"version": 1, "state": "in_progress"})
	viaKey("API key finishes the job", http.MethodPatch, http.StatusForbidden, map[string]any{"version": 1, "state": "done", "result": "full"})
	var state, result string
	if err := db.QueryRowContext(ctx, `SELECT state, COALESCE(result, '') FROM campaign_work_items WHERE tenant_id = $1 AND id = $2`,
		tenantA, mine.ID).Scan(&state, &result); err != nil || state != "open" || result != "" {
		t.Errorf("job after the API key: %q %q %v", state, result, err)
	}
	code, body = do(reader, http.MethodPatch, fixCampaign+"/work-items/"+mine.ID, map[string]any{"version": 1, "state": "in_progress"})
	want("the same person signed in starts it", code, http.StatusOK, body)

	// Every history line says where the change came from, so what an AI
	// application did is marked.
	asset, finding := id(), id()
	exec(`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'cj.example.com', 'domain')`, asset, tenantA)
	exec(`INSERT INTO findings (id, tenant_id, asset_id, title, message, severity, status, source, tool_name, fingerprint)
		VALUES ($1, $2, $3, 'cj', 'cj', 'high', 'new', 'manual', 'manual', $4)`, finding, tenantA, asset, "cj-"+finding)
	ai := []string{"X-Test-Provider", middleware.AuthProviderMCPOAuth}
	aiJob := created("AI application creates", admin, fixCampaign, map[string]any{"title": "Collect evidence"}, ai...)
	aiPath := fixCampaign + "/work-items/" + aiJob.ID
	code, body = do(admin, http.MethodPatch, aiPath, map[string]any{"version": 1, "title": "Collect the evidence"}, ai...)
	want("AI application updates", code, http.StatusOK, body)
	code, body = do(admin, http.MethodPost, aiPath+"/findings", map[string]any{"finding_ids": []string{finding}}, ai...)
	want("AI application links", code, http.StatusOK, body)
	code, body = do(admin, http.MethodDelete, aiPath+"/findings/"+finding, nil, ai...)
	want("AI application unlinks", code, http.StatusOK, body)
	code, body = do(admin, http.MethodPatch, aiPath, map[string]any{"version": 2, "state": "canceled", "state_note": "not needed"}, ai...)
	want("AI application cancels", code, http.StatusOK, body)
	var history string
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(string_agg(kind || ':' || via, ',' ORDER BY created_at), '')
		FROM campaign_work_item_events WHERE tenant_id = $1 AND work_item_id = $2`, tenantA, aiJob.ID).Scan(&history); err != nil {
		t.Errorf("history: %v", err)
	}
	if got := "created:mcp,updated:mcp,finding_linked:mcp,finding_unlinked:mcp,state_changed:mcp"; history != got {
		t.Errorf("history of the AI application's changes: %q, want %q", history, got)
	}
	var web int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM campaign_work_item_events
		WHERE tenant_id = $1 AND work_item_id = $2 AND via = 'web'`, tenantA, job.ID).Scan(&web); err != nil || web == 0 {
		t.Errorf("history of a person's changes is not marked web: %d %v", web, err)
	}

	// A campaign that holds jobs, finished or not, is not deleted.
	if err := fsvc.DeleteCampaign(ctx, tenantA, fixCampaign, auditapp.AuditContext{TenantID: tenantA}); !errors.Is(err, shared.ErrConflict) {
		t.Errorf("delete a Fix campaign with a job: %v, want a conflict", err)
	}
	if err := psvc.DeleteCampaign(ctx, tenantA, testCampaign); !errors.Is(err, shared.ErrConflict) {
		t.Errorf("delete a Test campaign with jobs: %v, want a conflict", err)
	}
}
