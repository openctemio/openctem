package server

// Every read that belongs to a finding asks the finding's own rule, over the
// whole composition root: the guard the server builds, not one built by hand
// from the enforcer, which can differ from it.

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const xoMemberRoleID = "00000000-0000-0000-0000-000000000003"

// findingReadRig is the stack with a pentest campaign, and people to read as.
type findingReadRig struct{ *mcpPermRig }

// findingReadRoutes are the GET routes under a finding's id, taken from the
// router so that a route added later is covered. The ids below a finding are
// ids nobody has.
func (r *findingReadRig) findingReadRoutes() []string {
	r.t.Helper()
	router, ok := r.srv.Config.Handler.(chi.Routes)
	if !ok {
		r.t.Fatal("the server's handler does not list its routes")
	}
	var out []string
	err := chi.Walk(router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(strings.ReplaceAll(route, "/*/", "/"), "/")
		for _, prefix := range []string{"/api/v1/findings/{", "/api/v1/compliance/findings/{", "/api/v1/verification-checklists/{"} {
			if method != http.MethodGet || !strings.HasPrefix(route, prefix) {
				continue
			}
			segs := strings.Split(route, "/")
			first := strings.Count(prefix, "/")
			for i, s := range segs {
				if i > first && strings.HasPrefix(s, "{") {
					segs[i] = shared.NewID().String()
				}
			}
			segs[first] = "@finding"
			if p := strings.Join(segs, "/"); !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
		return nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
	if len(out) < 25 {
		r.t.Fatalf("only %d reads found under a finding: %v", len(out), out)
	}
	return out
}

// person is a member of organization A with the Member role and a token.
func (r *findingReadRig) person() (shared.ID, string) {
	r.t.Helper()
	id := shared.NewID()
	r.exec(`INSERT INTO users (id, email, name) VALUES ($1, $2, 'p')`, id.String(), id.String()+"@xo.test")
	r.t.Cleanup(func() {
		_, _ = r.db.ExecContext(context.Background(), `DELETE FROM users WHERE id = $1`, id.String())
	})
	r.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'member')`, id.String(), r.tenantA.String())
	return id, r.tokenOf(id)
}

func (r *findingReadRig) tokenOf(id shared.ID) string {
	r.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, id.String(), r.tenantA.String(), xoMemberRoleID)
	return r.mintAs("member", id, r.tenantA, r.slugA, r.seedSession(id))
}

func (r *findingReadRig) sees(user shared.ID, asset string) {
	r.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`,
		user.String(), r.tenantA.String(), asset)
}

func (r *findingReadRig) read(token, route, finding string) (int, string) {
	return r.call(token, http.MethodGet, strings.Replace(route, "@finding", finding, 1), nil)
}

func TestFindingReads_AskOneRule_DB(t *testing.T) {
	t.Setenv("RATE_LIMIT_ENABLED", "false") // one person asks every read
	r := &findingReadRig{newMCPPermRig(t)}
	draft := r.uid()
	r.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, title, description, severity, status, fingerprint, pentest_campaign_id)
		VALUES ($1::uuid, $2, $3, 'pentest', 'manual', 'pentest-title', 'pentest-title', 'pentest-description', 'critical', 'draft', $1::text, $4)`,
		draft, r.tenantA.String(), r.assetIn, r.campaign)
	for _, f := range []string{r.pentest, draft, r.findingIn, r.findingOut} {
		r.seedEvidenceItem(r.tenantA, f)
	}
	routes := r.findingReadRoutes()
	tester := r.tokenOf(r.member)
	// The outsider works with the asset and is on no campaign.
	outsider, outsiderToken := r.person()
	r.sees(outsider, r.assetIn)
	key, err := r.services.APIKey.Create(t.Context(), apikey.CreateInput{TenantID: r.tenantA.String(), UserID: outsider.String(),
		Name: "reads-" + xoShort(outsider.String()), Scopes: []string{"findings:read"}, ExpiresInDays: 7, CreatedBy: outsider.String(),
		RateLimit: 5000})
	if err != nil {
		t.Fatal(err)
	}
	client, clientToken := r.person()
	r.sees(client, r.assetIn)
	r.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'client')`,
		r.tenantA.String(), r.campaign, client.String())

	t.Run("outside the campaign", func(t *testing.T) {
		for who, token := range map[string]string{"person": outsiderToken, "API key": key.Plaintext, "other organization": r.tokenB} {
			// The credential itself works.
			if who != "other organization" {
				if code, body := r.read(token, "/api/v1/findings/@finding/evidence-items", r.findingIn); code != http.StatusOK {
					t.Fatalf("%s on an ordinary finding: %d %.200s", who, code, body)
				}
			}
			asked := routes
			if who == "API key" { // a key may not send this many requests in a row
				asked = []string{"/api/v1/findings/@finding/evidence-items", "/api/v1/findings/@finding/transitions",
					"/api/v1/findings/@finding/sightings", "/api/v1/findings/@finding"}
			}
			for _, route := range asked {
				// A route the credential has no right to answers 403 for every id.
				ghostCode, ghost := r.read(token, route, r.uid())
				for name, finding := range map[string]string{"confirmed": r.pentest, "draft": draft} {
					code, body := r.read(token, route, finding)
					if code != http.StatusNotFound && code != http.StatusForbidden || code != ghostCode || xoNormalize(body) != xoNormalize(ghost) {
						t.Errorf("%s, %s finding, %s = %d, an id that does not exist = %d", who, name, route, code, ghostCode)
					}
				}
			}
		}
	})
	t.Run("client sees the published finding only", func(t *testing.T) {
		if code, _ := r.read(clientToken, "/api/v1/findings/@finding/evidence-items", r.pentest); code != http.StatusOK {
			t.Errorf("client on a published finding = %d, want 200", code)
		}
		for _, route := range routes {
			if code, _ := r.read(clientToken, route, draft); code != http.StatusNotFound && code != http.StatusForbidden {
				t.Errorf("client on a draft, %s = %d, want 404", route, code)
			}
		}
	})
	t.Run("campaign team and owner", func(t *testing.T) {
		ok := 0
		for _, route := range routes {
			ownerCode, _ := r.read(r.tokenA, route, r.pentest)
			testerCode, _ := r.read(tester, route, r.pentest)
			if testerCode != ownerCode && testerCode != http.StatusForbidden {
				t.Errorf("tester %s = %d, owner %d", route, testerCode, ownerCode)
			}
			if testerCode == http.StatusOK {
				ok++
			}
		}
		for _, sub := range []string{"", "/evidence-items", "/transitions", "/verification", "/priority-explanation", "/activities", "/comments"} {
			for who, token := range map[string]string{"tester": tester, "owner": r.tokenA} {
				if code, body := r.read(token, "/api/v1/findings/@finding"+sub, r.pentest); code != http.StatusOK {
					t.Errorf("%s GET /findings/{id}%s = %d %.200s, want 200", who, sub, code, body)
				}
			}
		}
		t.Logf("%d reads, %d of them answer 200 to the tester", len(routes), ok)
	})
	t.Run("ordinary findings", func(t *testing.T) {
		// A person who owns a fix task holding a finding outside their assets reads it.
		fixer, fixerToken := r.person()
		task := r.seedRemediationTask(r.tenantA)
		r.exec(`UPDATE remediation_tasks SET assignee_user_id = $1 WHERE id = $2`, fixer.String(), task)
		r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source) VALUES ($1, $2, $3, 'primary', 'manual')`,
			r.tenantA.String(), task, r.findingOut)
		for _, sub := range []string{"", "/evidence-items", "/transitions", "/verification", "/activities", "/comments"} {
			route := "/api/v1/findings/@finding" + sub
			for who, c := range map[string]struct {
				token, finding string
				want           int
			}{
				"person with the asset": {outsiderToken, r.findingIn, http.StatusOK},
				"person without it":     {outsiderToken, r.findingOut, http.StatusNotFound},
				"fixer of the task":     {fixerToken, r.findingOut, http.StatusOK},
				"fixer, other finding":  {fixerToken, r.findingIn, http.StatusNotFound},
				"other organization":    {r.tokenB, r.findingIn, http.StatusNotFound},
			} {
				if code, body := r.read(c.token, route, c.finding); code != c.want {
					t.Errorf("%s GET /findings/{id}%s = %d, want %d: %.200s", who, sub, code, c.want, body)
				}
			}
		}
		// Even a task that names a pentest finding opens none of it.
		r.exec(`INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, role, join_source) VALUES ($1, $2, $3, 'primary', 'manual')`,
			r.tenantA.String(), task, r.pentest)
		if code, _ := r.read(fixerToken, "/api/v1/findings/@finding/evidence-items", r.pentest); code != http.StatusNotFound {
			t.Errorf("fixer on a pentest finding = %d, want 404", code)
		}
	})
	t.Run("connected AI application", func(t *testing.T) {
		get := func() string {
			return r.tool("get_finding", map[string]any{"finding_id": r.pentest}, "findings:read")
		}
		if out := get(); !strings.Contains(out, "pentest-title") {
			t.Errorf("the tester's application lost the finding: %.300s", out)
		}
		was := r.member
		r.member = outsider
		defer func() { r.member = was }()
		if out := get(); strings.Contains(out, "pentest-title") || strings.Contains(out, "pentest-description") {
			t.Error("an application of a person outside the campaign reads the finding")
		}
	})
}
