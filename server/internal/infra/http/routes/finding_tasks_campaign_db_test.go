package routes

// The tasks and runs about a finding (an AI analysis job, a retest, a
// validation) are read by whoever may open the finding: the run by id, the
// logs, a command's payload and result, and the lists, their totals and the
// lookup. The routes run as registered, with the real services, enforcer and
// repositories.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	commandapp "github.com/openctemio/openctem/server/internal/app/command"
	"github.com/openctemio/openctem/server/internal/app/commandlog"
	"github.com/openctemio/openctem/server/internal/app/datascope"
	runlogapp "github.com/openctemio/openctem/server/internal/app/runlog"
	"github.com/openctemio/openctem/server/internal/app/scanrun"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	"github.com/openctemio/openctem/server/pkg/validator"
)

// findingTasks are the commands and runs seeded about one finding.
type findingTasks struct {
	name           string
	commands, runs []string
	host           string // the host its retest's check contacted
	plannedHost    string // the target of a job that recorded no connection
	planned        string // that job, a day before the others
	readers        []shared.ID
}

func TestFindingTasks_FollowThePentestCampaign_DB(t *testing.T) {
	saved := []Middleware{csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware,
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware, dataScopeGuardMiddleware}
	t.Cleanup(func() {
		csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = saved[0], saved[1], saved[2]
		permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = saved[3], saved[4], saved[5]
		dataScopeGuardMiddleware = saved[6]
	})
	csrfProtectionMiddleware, readRateLimitMiddleware, activeMembershipFromJWTMiddleware = nil, nil, nil
	permissionSyncMiddleware, ssoEnforcementMiddleware, ipAllowlistMiddleware = nil, nil, nil
	dataScopeGuardMiddleware = nil

	h := newCampaignHarness(t)
	h.t.Cleanup(func() {
		for _, q := range []string{`DELETE FROM scan_run_logs WHERE tenant_id = $1`, `DELETE FROM scan_runs WHERE tenant_id = $1`,
			`DELETE FROM ai_runs WHERE tenant_id = $1`, `DELETE FROM finding_retests WHERE tenant_id = $1`, `DELETE FROM commands WHERE tenant_id = $1`} {
			_, _ = h.db.ExecContext(context.Background(), q, h.tenant.String())
		}
	})
	// Everybody sees every asset: only the campaign decides.
	role := shared.NewID()
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, has_full_data_access) VALUES ($1, $2, $3, $3, TRUE)`,
		role.String(), h.tenant.String(), "all-data-"+role.String()[:8])
	for _, u := range []shared.ID{h.lead, h.client, h.outsider} {
		h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, u.String(), h.tenant.String(), role.String())
	}
	people := map[string]shared.ID{"lead": h.lead, "client": h.client, "member outside the campaign": h.outsider, "administrator": h.admin}

	seen := []findingTasks{
		h.seedFindingTasks("published", h.published, h.lead, h.client, h.admin),
		h.seedFindingTasks("unpublished", h.unpublished, h.lead, h.admin),
		h.seedFindingTasks("no campaign", h.noCampaign, h.admin),
		h.seedFindingTasks("ordinary", h.genericFinding, h.lead, h.client, h.outsider, h.admin),
	}
	// A command and a run about no finding: always listed.
	plainCommand, plainRun := shared.NewID().String(), shared.NewID().String()
	h.exec(`INSERT INTO commands (id, tenant_id, type, payload, status) VALUES ($1, $2, 'scan', '{"scanner":"httpx"}', 'completed')`, plainCommand, h.tenant.String())
	h.exec(`INSERT INTO scan_runs (id, tenant_id, kind, trigger_type, status) VALUES ($1, $2, 'connector', 'manual', 'completed')`, plainRun, h.tenant.String())

	get := h.findingTaskRoutes()
	list := func(who string, user shared.ID, path string) ([]string, int64) {
		t.Helper()
		code, body := get(user, path)
		var page struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
			Total int64 `json:"total"`
		}
		if err := json.Unmarshal([]byte(body), &page); code != http.StatusOK || err != nil {
			t.Fatalf("%s lists %s: %d %v %s", who, path, code, err, body)
		}
		ids := make([]string, len(page.Data))
		for i, d := range page.Data {
			ids[i] = d.ID
		}
		slices.Sort(ids)
		return ids, page.Total
	}
	for who, user := range people {
		t.Run(who, func(t *testing.T) {
			code, body := get(user, "/api/v1/commands?per_page=100")
			var page struct {
				Data []struct {
					ID      string          `json:"id"`
					Payload json.RawMessage `json:"payload"`
					Result  json.RawMessage `json:"result"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(body), &page); code != http.StatusOK || err != nil {
				t.Fatalf("commands: %d %v %s", code, err, body)
			}
			content := map[string]string{}
			for _, c := range page.Data {
				content[c.ID] = string(c.Payload) + string(c.Result)
			}
			wantCommands, wantRuns := []string{plainCommand}, []string{plainRun}
			for _, f := range seen {
				reads := slices.Contains(f.readers, user)
				want := http.StatusNotFound
				if reads {
					want = http.StatusOK
					wantCommands, wantRuns = append(wantCommands, f.commands...), append(wantRuns, f.runs...)
				}
				for _, id := range f.commands {
					if code, body := get(user, "/api/v1/commands/"+id+"/logs"); code != want || strings.Contains(body, "LOG-MARKER") != reads {
						t.Errorf("%s: command logs %d %s, want %d", f.name, code, body, want)
					}
					c := content[id]
					if strings.Contains(c, "PAYLOAD-MARKER") != reads || strings.Contains(c, "RESULT-MARKER") != reads {
						t.Errorf("%s: listed command carries %q, want its payload and result = %v", f.name, c, reads)
					}
				}
				for _, id := range f.runs {
					for _, part := range []string{"", "/log", "/tasks", "/stages", "/events"} {
						if code, body := get(user, "/api/v1/scan-runs/"+id+part); code != want {
							t.Errorf("%s: run%s %d %s, want %d", f.name, part, code, body, want)
						}
					}
				}
				code, body := get(user, "/api/v1/scan-runs/lookup?q="+f.host)
				if code != http.StatusOK || strings.Contains(body, f.commands[0]) != reads {
					t.Errorf("%s: lookup of its host: %d %s, want its task shown = %v", f.name, code, body, reads)
				}
				// Never "no" when a task was left out, and the answer says so.
				if wantLimited := user != h.admin; strings.Contains(body, `"limited":true`) != wantLimited || strings.Contains(body, `"answer":"no"`) {
					t.Errorf("%s: lookup %s, want limited = %v and never no", f.name, body, wantLimited)
				}
				// A job known by its target list only, in a window that holds
				// nothing else.
				from, to := time.Now().Add(-30*time.Hour).UTC(), time.Now().Add(-26*time.Hour).UTC()
				code, body = get(user, "/api/v1/scan-runs/lookup?q="+f.plannedHost+"&from="+from.Format(time.RFC3339)+"&to="+to.Format(time.RFC3339))
				if code != http.StatusOK || strings.Contains(body, f.planned) != reads || strings.Contains(body, `"answer":"likely"`) != reads {
					t.Errorf("%s: lookup of its planned host: %d %s, want its job shown = %v", f.name, code, body, reads)
				}
				if wantLimited := user != h.admin; strings.Contains(body, `"limited":true`) != wantLimited || strings.Contains(body, `"answer":"no"`) ||
					!strings.Contains(body, `"unplaced_tasks":0`) || !strings.Contains(body, `"incomplete":false`) {
					t.Errorf("%s: lookup of its planned host: %s, want limited = %v, never no, and no other count", f.name, body, wantLimited)
				}
			}
			slices.Sort(wantCommands)
			slices.Sort(wantRuns)
			if ids, total := list(who, user, "/api/v1/commands?per_page=100"); !slices.Equal(ids, wantCommands) || total != int64(len(wantCommands)) {
				t.Errorf("commands: %v (total %d), want %v", ids, total, wantCommands)
			}
			if ids, total := list(who, user, "/api/v1/scan-runs/?per_page=100"); !slices.Equal(ids, wantRuns) || total != int64(len(wantRuns)) {
				t.Errorf("runs: %v (total %d), want %v", ids, total, wantRuns)
			}
			// The total of a short page and of a filter counts the same rows.
			if _, total := list(who, user, "/api/v1/commands?per_page=1&status=completed"); total != int64(len(wantCommands)) {
				t.Errorf("commands, one a page: total %d, want %d", total, len(wantCommands))
			}
			if _, total := list(who, user, "/api/v1/scan-runs/?per_page=1&kind=retest,validation"); total != int64(len(wantRuns)-1) {
				t.Errorf("runs about findings: total %d, want %d", total, len(wantRuns)-1)
			}
		})
	}
}

// seedFindingTasks stores, about one finding: a retest with its check and
// reach commands, a validate job and an AI analysis job, each with a log
// line, a job that recorded no connection, and a retest and a validation run. commands[0] is the retest's
// check, which contacted host.
func (h *campaignHarness) seedFindingTasks(name string, finding shared.ID, readers ...shared.ID) findingTasks {
	h.t.Helper()
	tid := h.tenant.String()
	command := func(typ, payload string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO commands (id, tenant_id, type, payload, result, status) VALUES ($1, $2, $3, $4::jsonb, '{"out":"RESULT-MARKER"}', 'completed')`, id, tid, typ, payload)
		lines := `[{"ts":"2026-10-07T10:00:00Z","level":"info","msg":"LOG-MARKER","source":"sensor"}]`
		h.exec(`INSERT INTO command_logs (tenant_id, command_id, seq, lines, line_count, bytes, dropped) VALUES ($1, $2, 0, $3::jsonb, 1, $4, 0)`,
			tid, id, lines, len(lines))
		return id
	}
	run := func(kind string) string {
		id := shared.NewID().String()
		h.exec(`INSERT INTO scan_runs (id, tenant_id, kind, subject, trigger_type, status)
			VALUES ($1, $2, $3, jsonb_build_object('finding_id', $4::text), 'manual', 'completed')`, id, tid, kind, finding.String())
		return id
	}
	check, reach := command("scan", `{"scanner":"nuclei","target":"PAYLOAD-MARKER"}`), command("scan", `{"scanner":"httpx","target":"PAYLOAD-MARKER"}`)
	validate := command("validate", fmt.Sprintf(`{"finding_id":%q,"note":"PAYLOAD-MARKER"}`, finding.String()))
	analyze := command("analyze", `{"job":{"text":"PAYLOAD-MARKER"}}`)
	h.exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at, check_command_id, reach_command_id)
		VALUES ($1, $2, $3, 'manual', 'confirmed', 'tpl', 'https://a.example.com', now() + interval '1 hour', $4, $5)`,
		shared.NewID().String(), tid, finding.String(), check, reach)
	h.exec(`INSERT INTO ai_runs (tenant_id, use_case, kind, subject_type, subject_id, executor, status, command_id)
		VALUES ($1, 'triage', 'triage.v1', 'finding', $2, 'tenant_worker', 'failed', $3)`, tid, finding.String(), analyze)
	host := "h" + finding.String()[24:] + ".example.com"
	h.exec(`INSERT INTO scan_run_logs (tenant_id, command_id, about_finding, tool, egress_via, hosts_total, completed_at)
		VALUES ($1, $2, TRUE, 'nuclei', 'direct', 1, now() - interval '1 hour')`, tid, check)
	h.exec(`INSERT INTO scan_run_log_hosts (tenant_id, command_id, host, requests, first_at, last_at)
		VALUES ($1, $2, $3, 1, now() - interval '2 hours', now() - interval '1 hour')`, tid, check, host)
	plannedHost := "p" + finding.String()[24:] + ".example.com"
	planned := command("validate", fmt.Sprintf(`{"finding_id":%q,"scanner":"nuclei","targets":[%q],"note":"PAYLOAD-MARKER"}`, finding.String(), plannedHost))
	h.exec(`UPDATE commands SET acknowledged_at = now() - interval '28 hours', created_at = now() - interval '29 hours',
		completed_at = now() - interval '27 hours' WHERE id = $1`, planned)
	return findingTasks{name: name, commands: []string{check, reach, validate, analyze, planned}, runs: []string{run("retest"), run("validation")},
		host: host, plannedHost: plannedHost, planned: planned, readers: readers}
}

// findingTaskRoutes mounts the command and scan run routes for the harness's
// people, who hold commands:read, scans:read and findings:read.
func (h *campaignHarness) findingTaskRoutes() func(user shared.ID, path string) (int, string) {
	h.t.Helper()
	db, log := &postgres.DB{DB: h.db}, logger.NewNop()
	enforcer := datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		return datascope.Caller{UserID: middleware.GetUserID(ctx), IsAdmin: middleware.IsAdmin(ctx)}
	}, log)
	logs := commandlog.NewService(postgres.NewCommandLogRepository(db))
	commands := handler.NewCommandHandler(commandapp.NewService(postgres.NewCommandRepository(db), log), validator.New(), log)
	commands.SetCommandLogs(logs)
	commands.SetFindingScope(enforcer)
	runs := handler.NewScanWorkflowHandler(scanrun.NewService(postgres.NewScanWorkflowRepository(db), postgres.NewScanWorkflowStepRepository(db),
		postgres.NewScanRunRepository(db), postgres.NewStepRunRepository(db), nil, postgres.NewCommandRepository(db), nil, log), nil, log)
	runs.SetFindingScope(enforcer)
	runs.SetRunLog(runlogapp.NewService(postgres.NewRunLogRepository(db), logs))

	auth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := r.Header.Get("X-Test-User")
			ctx := context.WithValue(r.Context(), middleware.UserIDKey, user)
			ctx = context.WithValue(ctx, middleware.TenantIDKey, h.tenant.String())
			ctx = context.WithValue(ctx, middleware.IsAdminKey, user == h.admin.String())
			ctx = context.WithValue(ctx, middleware.PermissionsKey,
				[]string{permission.CommandsRead.String(), permission.ScansRead.String(), permission.FindingsRead.String()})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
	router := infrahttp.NewChiRouter()
	registerCommandRoutes(router, commands, auth, nil)
	registerScanWorkflowRoutes(router, runs, auth, nil, nil)
	mux := router.(interface{ Handler() http.Handler }).Handler()
	return func(user shared.ID, path string) (int, string) {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		req.Header.Set("X-Test-User", user.String())
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
}
