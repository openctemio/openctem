package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/aitriage"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/entitlement"
	"github.com/openctemio/openctem/server/internal/app/lifecycle"
	"github.com/openctemio/openctem/server/internal/app/platformchange"
	"github.com/openctemio/openctem/server/internal/app/scanpolicy"
	"github.com/openctemio/openctem/server/internal/app/suspension"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/limits"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// What a platform administrator changes for an organization, in that
// organization's own audit log, over the real routes and database
// (docs/specs/platform-changes-in-organization-log.md).

type noSecondCode struct{}

func (noSecondCode) StepUp(context.Context, *admin.AdminUser, string, string, adminconsole.ClientInfo) error {
	return nil
}

// orgChoices are the organization's own settings the scan policy reads.
type orgChoices struct{}

func (orgChoices) GetScanGovernanceSettings(context.Context, string) (*tenant.ScanGovernanceSettings, error) {
	return &tenant.ScanGovernanceSettings{}, nil
}

// brokenLog is an organization log that can be made to refuse.
type brokenLog struct {
	next   platformchange.AuditLogger
	broken bool
}

func (b *brokenLog) LogEvent(ctx context.Context, actx auditapp.AuditContext, ev auditapp.AuditEvent) error {
	if b.broken {
		return errors.New("audit store is away")
	}
	return b.next.LogEvent(ctx, actx, ev)
}

type changeHarness struct {
	*chainHarness
	log *brokenLog
	ops *consoleAdmin
	sup *consoleAdmin
}

func newChangeHarness(t *testing.T) *changeHarness {
	g := &changeHarness{log: &brokenLog{}}
	g.chainHarness = newChainHarness(t, func(hs *Handlers, db *postgres.DB, _ *adminconsole.Service) {
		log := logger.NewNop()
		orgLog := auditapp.NewAuditService(postgres.NewAuditRepository(db), log)
		g.log.next = orgLog
		changes := platformchange.NewRecorder(g.log, log)
		adminLog := postgres.NewAuditLogRepository(db)

		ent := entitlement.NewService(postgres.NewLimitsRepository(db), adminLog, log)
		ent.SetPlatformChanges(changes)
		hs.Limits = handler.NewLimitsHandler(ent, noSecondCode{}, log)

		pol := scanpolicy.NewService(postgres.NewScanPolicyRepository(db), adminLog, nil, nil, nil, log)
		pol.SetSettings(orgChoices{})
		pol.SetPlatformChanges(changes)
		hs.AdminScanPolicy = handler.NewAdminScanPolicyHandler(pol, noSecondCode{}, log)

		budget := aitriage.NewBudgetService(postgres.NewAITriageBudgetRepository(db), aitriage.BudgetServiceConfig{Enabled: true, DefaultTokensPerMonth: 1000}, log)
		hs.AdminAIBudget = handler.NewAdminAIBudgetHandler(budget, adminLog, changes, log)
		hs.IdleWorkspace = handler.NewIdleWorkspaceHandler(lifecycle.NewService(postgres.NewIdleLifecycleRepository(db), orgLog, adminLog, nil, nil, log), log)
	})
	g.ops, g.sup = g.newAdmin(admin.AdminRoleOpsAdmin), g.newAdmin(admin.AdminRoleSuperAdmin)
	for _, a := range []*consoleAdmin{g.ops, g.sup} {
		a.verify()
		a.autoStepUp = true
	}
	return g
}

type changeRow struct {
	action, email, result, severity, resource, name, message, changes, whole string
}

func (g *changeHarness) rows(org string) []changeRow {
	g.t.Helper()
	rows, err := g.db.QueryContext(g.t.Context(), `SELECT action, COALESCE(actor_email, ''), result, severity, COALESCE(resource_id::text, ''), COALESCE(resource_name, ''),
			COALESCE(message, ''), COALESCE(changes::text, ''), row_to_json(a)::text
		FROM audit_logs a WHERE tenant_id = $1 AND action IN ('platform.setting_changed', 'tenant.idle_policy_changed') ORDER BY logged_at, id`, org)
	if err != nil {
		g.t.Fatal(err)
	}
	defer rows.Close()
	out := []changeRow{}
	for rows.Next() {
		var r changeRow
		if err := rows.Scan(&r.action, &r.email, &r.result, &r.severity, &r.resource, &r.name, &r.message, &r.changes, &r.whole); err != nil {
			g.t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		g.t.Fatal(err)
	}
	return out
}

func TestPlatformChange_WrittenToOrganizationLog_DB(t *testing.T) {
	g := newChangeHarness(t)
	org, other := g.organization(0), g.organization(0)
	base := "/api/v1/admin/tenants/" + org

	for _, c := range []struct {
		name          string
		by            *consoleAdmin
		method, path  string
		body          map[string]any
		item          string
		before, after []string
	}{
		{"set a limit", g.ops, http.MethodPut, "/limits/assets", map[string]any{"value": 5000, "reason": "contract 2027"},
			"limit.assets", []string{`"limit": "unlimited"`}, []string{`"limit": 5000`, `"reason": "contract 2027"`}},
		{"change it", g.ops, http.MethodPut, "/limits/assets", map[string]any{"value": 9000, "reason": "second site"},
			"limit.assets", []string{`"limit": 5000`}, []string{`"limit": 9000`, `"reason": "second site"`}},
		{"remove it", g.ops, http.MethodDelete, "/limits/assets", nil,
			"limit.assets", []string{`"limit": 9000`}, []string{`"limit": "unlimited"`}},
		{"lock a module", g.ops, http.MethodPut, "/modules/pentest/deny", map[string]any{"reason": "not in use"},
			"feature.pentest", []string{`"available": true`}, []string{`"available": false`, `"reason": "not in use"`}},
		{"open it", g.ops, http.MethodDelete, "/modules/pentest/deny", map[string]any{"reason": "in use again"},
			"feature.pentest", []string{`"available": false`}, []string{`"available": true`, `"reason": "in use again"`}},
		{"set the AI use", g.ops, http.MethodPut, "/ai-budget", map[string]any{"monthly_tokens": 700, "reason": "pilot"},
			"ai_use", []string{`"per_month": 1000`}, []string{`"per_month": 700`, `"reason": "pilot"`}},
		{"remove the AI use", g.ops, http.MethodDelete, "/ai-budget", nil,
			"ai_use", []string{`"per_month": 700`}, []string{`"per_month": 1000`}},
		{"allow shared sensors", g.sup, http.MethodPut, "/shared-sensors", map[string]any{"access": "allow", "reason": "asked by phone", "totp_code": "000000"},
			"shared_sensors", []string{`"access": "instance default"`}, []string{`"access": "allow"`, `"reason": "asked by phone"`}},
		{"force scan approval", g.sup, http.MethodPut, "/scan-approval-policy", map[string]any{"policy": "strict", "reason": "audit finding", "totp_code": "000000"},
			"scan_approval", []string{`"set_by_platform": "platform default"`}, []string{`"set_by_platform": "strict"`, `"reason": "audit finding"`}},
	} {
		had := len(g.rows(org))
		if strings.Contains(c.path, "shared") || strings.Contains(c.path, "scan-approval") {
			c.by.resetReplayGuard()
			c.body["totp_code"] = c.by.freshCode(false)
		}
		if code, body := c.by.do(c.method, base+c.path, c.body, true); code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.name, code, body)
		}
		rows := g.rows(org)
		if len(rows) != had+1 {
			t.Errorf("%s: %d new entries in the organization's log, want 1", c.name, len(rows)-had)
			continue
		}
		r := rows[len(rows)-1]
		if r.action != "platform.setting_changed" || r.resource != c.item || r.result != "success" || r.severity != "high" || r.name == "" ||
			r.message != "A platform administrator changed this setting" {
			t.Errorf("%s: entry %+v", c.name, r)
		}
		var ch struct{ Before, After json.RawMessage }
		if err := json.Unmarshal([]byte(r.changes), &ch); err != nil {
			t.Errorf("%s: changes %q: %v", c.name, r.changes, err)
			continue
		}
		for _, want := range c.before {
			if !strings.Contains(string(ch.Before), want) {
				t.Errorf("%s: before %s, want %s", c.name, ch.Before, want)
			}
		}
		for _, want := range c.after {
			if !strings.Contains(string(ch.After), want) {
				t.Errorf("%s: after %s, want %s", c.name, ch.After, want)
			}
		}
		g.nobodyNamed(c.name, r)
	}

	// The idle policy has an action of its own; it names nobody either.
	if code, body := g.ops.do(http.MethodPut, base+"/idle/policy", map[string]any{"enabled": true, "reason": "unused"}, true); code != http.StatusOK {
		t.Fatalf("idle policy: %d %s", code, body)
	}
	last := g.rows(org)
	if r := last[len(last)-1]; r.action != "tenant.idle_policy_changed" {
		t.Errorf("idle policy: %+v", r)
	} else {
		g.nobodyNamed("idle policy", r)
	}

	// The platform's log still says who.
	if found, row := g.auditRow("organization.limit_set", org); !found || !strings.Contains(row, "9000") && !strings.Contains(row, "5000") {
		t.Errorf("platform log: %v %s", found, row)
	}
	var named int
	if err := g.db.QueryRowContext(g.t.Context(), `SELECT count(*) FROM admin_audit_logs WHERE resource_id = $1 AND admin_email IN ($2, $3)`,
		org, g.ops.a.Email(), g.sup.a.Email()).Scan(&named); err != nil || named < 9 {
		t.Errorf("the platform log names the administrator in %d entries, %v", named, err)
	}

	// The organization's owner reads it; another organization's does not.
	read := func(id string) string {
		code, body := g.send(http.MethodGet, "/api/v1/audit-logs?per_page=100", map[string]string{"Authorization": "Bearer " + g.tenantToken(id, "owner")})
		if code != http.StatusOK {
			t.Fatalf("read the organization's log: %d %s", code, body)
		}
		return body
	}
	if own := read(org); !strings.Contains(own, "platform.setting_changed") || !strings.Contains(own, "contract 2027") || strings.Contains(own, g.ops.a.Email()) {
		t.Errorf("the owner reads %s", own)
	}
	if theirs := read(other); strings.Contains(theirs, "platform.setting_changed") || strings.Contains(theirs, org) || len(g.rows(other)) != 0 {
		t.Errorf("another organization reads %s", theirs)
	}
}

// A temporary limit in the organization's log says what follows it, and removing
// it says which limit is back, not "unlimited". Every entry equals what the
// administrator reads of the limits before and after the change.
func TestPlatformChange_TemporaryLimitSaysWhatFollows_DB(t *testing.T) {
	g := newChangeHarness(t)
	org := g.organization(0)
	base := "/api/v1/admin/tenants/" + org + "/limits/assets"
	until := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	type values map[string]any
	limit := func(v any) values { return values{"limit": v} }
	temporary := func(v, after any) values { return values{"limit": v, "until": until, "limit_after": after} }
	put := func(v int, more map[string]any) map[string]any {
		b := map[string]any{"value": v, "reason": "trial"}
		for k, x := range more {
			b[k] = x
		}
		return b
	}
	ends := map[string]any{"expires_at": until}
	read := func() values {
		t.Helper()
		code, body := g.ops.do(http.MethodGet, "/api/v1/admin/tenants/"+org+"/limits", nil, true)
		var sum entitlement.Summary
		if code != http.StatusOK || json.Unmarshal([]byte(body), &sum) != nil {
			t.Fatalf("read the limits: %d %s", code, body)
		}
		shown := func(n int) any {
			if n == limits.Unlimited {
				return "unlimited"
			}
			return float64(n)
		}
		for _, e := range sum.Limits {
			if e.Key != limits.Assets {
				continue
			}
			v := limit(shown(e.Limit))
			if e.ExpiresAt != nil {
				v["until"] = e.ExpiresAt.UTC().Format(time.RFC3339)
			}
			if e.LimitAfter != nil {
				v["limit_after"] = shown(*e.LimitAfter)
			}
			return v
		}
		t.Fatalf("no limit of assets in %s", body)
		return nil
	}
	const passed = "its end date passes"
	for _, c := range []struct {
		name          string
		method        string
		body          map[string]any
		before, after values
	}{
		{"temporary over nothing", http.MethodPut, put(100, ends), limit("unlimited"), temporary(100., "unlimited")},
		{"remove it", http.MethodDelete, nil, temporary(100., "unlimited"), limit("unlimited")},
		{"base", http.MethodPut, put(5000, nil), limit("unlimited"), limit(5000.)},
		{"temporary over the base", http.MethodPut, put(9000, ends), limit(5000.), temporary(9000., 5000.)},
		{"second temporary", http.MethodPut, put(7000, ends), temporary(9000., 5000.), temporary(7000., 5000.)},
		{"another limit afterwards", http.MethodPut, put(7000, map[string]any{"expires_at": until, "limit_after": 6000}), temporary(7000., 5000.), temporary(7000., 6000.)},
		{"remove the temporary", http.MethodDelete, nil, temporary(7000., 6000.), limit(6000.)},
		{"remove the base", http.MethodDelete, nil, limit(6000.), limit("unlimited")},
		// An ended one is still stored, and the limit before it applies again.
		{"base again", http.MethodPut, put(5000, nil), limit("unlimited"), limit(5000.)},
		{"one that ends", http.MethodPut, put(9000, ends), limit(5000.), temporary(9000., 5000.)},
		{passed, "", nil, temporary(9000., 5000.), limit(5000.)},
		{"replace the ended one", http.MethodPut, put(7000, ends), limit(5000.), temporary(7000., 5000.)},
		{passed, "", nil, temporary(7000., 5000.), limit(5000.)},
		{"remove the ended one", http.MethodDelete, nil, limit(5000.), limit("unlimited")},
	} {
		if got := read(); !reflect.DeepEqual(got, c.before) {
			t.Errorf("before %s the limits say %v, want %v", c.name, got, c.before)
		}
		had := len(g.rows(org))
		if c.name == passed {
			g.exec(`UPDATE tenant_limits SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1 AND limit_key = 'assets'`, org)
		} else if code, body := g.ops.do(c.method, base, c.body, true); code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.name, code, body)
		}
		if got := read(); !reflect.DeepEqual(got, c.after) {
			t.Errorf("after %s the limits say %v, want %v", c.name, got, c.after)
		}
		rows := g.rows(org)
		if c.name == passed {
			continue
		}
		if len(rows) != had+1 {
			t.Fatalf("%s: %d new entries, want 1", c.name, len(rows)-had)
		}
		var ch struct{ Before, After values }
		if err := json.Unmarshal([]byte(rows[len(rows)-1].changes), &ch); err != nil {
			t.Fatal(err)
		}
		delete(ch.After, "reason")
		if !reflect.DeepEqual(ch.Before, c.before) || !reflect.DeepEqual(ch.After, c.after) {
			t.Errorf("%s: %v to %v, want %v to %v", c.name, ch.Before, ch.After, c.before, c.after)
		}
	}
	var left int
	if err := g.db.QueryRowContext(t.Context(), `SELECT count(*) FROM tenant_limits WHERE tenant_id = $1`, org).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d limits are still stored, %v", left, err)
	}
}

// nobodyNamed fails when any column of the entry says who the administrator is
// or where they were.
func (g *changeHarness) nobodyNamed(what string, r changeRow) {
	g.t.Helper()
	if r.email != auditapp.PlatformActor {
		g.t.Errorf("%s: actor %q", what, r.email)
	}
	for _, a := range []*consoleAdmin{g.ops, g.sup} {
		for _, s := range []string{a.a.Email(), a.a.ID().String(), a.userID.String(), "Chain admin", "127.0.0.1", "Go-http-client", "step_up"} {
			if strings.Contains(r.whole, s) {
				g.t.Errorf("%s: the entry holds %q: %s", what, s, r.whole)
			}
		}
	}
}

func TestPlatformChange_NoRecordNoChange_DB(t *testing.T) {
	g := newChangeHarness(t)
	org := g.organization(0)
	base := "/api/v1/admin/tenants/" + org
	if code, body := g.ops.do(http.MethodPut, base+"/limits/assets", map[string]any{"value": 5000, "reason": "contract"}, true); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if code, body := g.ops.do(http.MethodPut, base+"/modules/reports/deny", map[string]any{"reason": "contract"}, true); code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	g.log.broken = true
	code2 := func(b map[string]any) map[string]any {
		g.sup.resetReplayGuard()
		b["totp_code"] = g.sup.freshCode(false)
		return b
	}
	for _, c := range []struct {
		by           *consoleAdmin
		method, path string
		body         map[string]any
	}{
		{g.ops, http.MethodPut, "/limits/assets", map[string]any{"value": 1, "reason": "x"}},
		{g.ops, http.MethodDelete, "/limits/assets", nil},
		{g.ops, http.MethodPut, "/modules/pentest/deny", map[string]any{"reason": "x"}},
		{g.ops, http.MethodDelete, "/modules/reports/deny", map[string]any{"reason": "x"}},
		{g.ops, http.MethodPut, "/ai-budget", map[string]any{"monthly_tokens": 1}},
		{g.ops, http.MethodDelete, "/ai-budget", nil},
		{g.sup, http.MethodPut, "/shared-sensors", map[string]any{"access": "deny", "reason": "x"}},
		{g.sup, http.MethodPut, "/scan-approval-policy", map[string]any{"policy": "strict", "reason": "x"}},
	} {
		if c.by == g.sup {
			c.body = code2(c.body)
		}
		if code, body := c.by.do(c.method, base+c.path, c.body, true); code != http.StatusServiceUnavailable || !strings.Contains(body, "was not made") {
			t.Errorf("%s %s: %d %s", c.method, c.path, code, body)
		}
	}
	var value, denies, budgets int
	var shared, approval *string
	if err := g.db.QueryRowContext(g.t.Context(), `SELECT (SELECT value FROM tenant_limits WHERE tenant_id = t.id AND limit_key = 'assets'),
			(SELECT count(*) FROM tenant_feature_denies WHERE tenant_id = t.id AND feature = 'reports'),
			(SELECT count(*) FROM tenant_feature_denies WHERE tenant_id = t.id AND feature = 'pentest'),
			t.shared_sensors_access, t.scan_approval_policy
		FROM tenants t WHERE t.id = $1`, org).Scan(&value, &denies, &budgets, &shared, &approval); err != nil {
		t.Fatal(err)
	}
	if value != 5000 || denies != 1 || budgets != 0 || shared != nil && *shared != "" || approval != nil {
		t.Errorf("changed without a record: limit %d, reports %d, pentest %d, shared %v, approval %v", value, denies, budgets, shared, approval)
	}
	if code, body := g.ops.do(http.MethodGet, base+"/ai-budget", nil, true); code != http.StatusOK || !strings.Contains(body, `"monthly_tokens":1000`) {
		t.Errorf("AI use changed without a record: %d %s", code, body)
	}

	// Nothing to remove is not an entry.
	g.log.broken = false
	had := len(g.rows(org))
	if code, _ := g.ops.do(http.MethodDelete, base+"/limits/seats", nil, true); code != http.StatusNotFound || len(g.rows(org)) != had {
		t.Errorf("removing a limit that is not there: %d, %d entries", code, len(g.rows(org))-had)
	}
}

// A reason from before the upgrade was written for administrators only. A
// change of the same setting does not bring it to the organization.
func TestPlatformChange_OldReasonsStayInternal_DB(t *testing.T) {
	g := newChangeHarness(t)
	org := g.organization(0)
	base := "/api/v1/admin/tenants/" + org
	for _, q := range []string{
		`INSERT INTO tenant_limits (tenant_id, limit_key, value, reason) VALUES ($1, 'assets', 5000, 'unpaid invoice')`,
		`INSERT INTO tenant_limits (tenant_id, limit_key, value, reason, expires_at) VALUES ($1, 'seats', 5, 'unpaid invoice', now() + interval '1 day')`,
		`INSERT INTO tenant_feature_denies (tenant_id, feature, reason) VALUES ($1, 'pentest', 'unpaid invoice')`,
	} {
		g.exec(q, org)
	}
	for _, c := range []struct {
		method, path string
		body         map[string]any
	}{
		{http.MethodPut, "/limits/assets", map[string]any{"value": 6000, "reason": "new contract"}},
		{http.MethodDelete, "/limits/seats", nil},
		{http.MethodDelete, "/modules/pentest/deny", map[string]any{"reason": "new contract"}},
	} {
		if code, body := g.ops.do(c.method, base+c.path, c.body, true); code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.path, code, body)
		}
	}
	rows := g.rows(org)
	if len(rows) != 3 {
		t.Errorf("%d entries, want 3", len(rows))
	}
	for _, r := range rows {
		if strings.Contains(r.whole, "invoice") {
			t.Errorf("an earlier reason reached the organization: %s", r.whole)
		}
	}
}

// The address of the administrator and a secret in the reason stay out, also
// for the entry that says a change was not saved.
func TestPlatformChange_NoSecrets_DB(t *testing.T) {
	g := newChangeHarness(t)
	org := g.organization(0)
	id, _ := shared.IDFromString(org)
	ctx := httpsec.WithClientIP(context.Background(), "198.51.100.7")
	token := "ghp_" + strings.Repeat("a1B2", 9)
	err := platformchange.NewRecorder(g.log.next, logger.NewNop()).Apply(ctx, platformchange.Change{
		TenantID: id, Item: "relay", Name: "Relay", Before: platformchange.Values{"password": "old-pass"},
		After: platformchange.Values{"password": "new-pass"}, Reason: "use " + token,
	}, func() error { return errors.New("database went away: internal detail") })
	if err == nil {
		t.Fatal("the failure of the save is lost")
	}
	rows := g.rows(org)
	if len(rows) != 2 || rows[1].result != "failure" || rows[1].message != "The change of the entry before this one was not saved" {
		t.Fatalf("entries: %+v", rows)
	}
	for _, r := range rows {
		for _, s := range []string{"198.51.100.7", token, "old-pass", "new-pass", "internal detail"} {
			if strings.Contains(r.whole, s) {
				t.Errorf("the entry holds %q: %s", s, r.whole)
			}
		}
	}
}

// Suspending already named nobody, but its entry carried the address of the
// request.
func TestPlatformActor_LeavesOutTheAddress_DB(t *testing.T) {
	g := newChangeHarness(t)
	org := g.organization(0)
	ctx := httpsec.WithClientIP(context.Background(), "198.51.100.7")
	var _ suspension.TenantAudit = g.audit
	if err := g.audit.LogEvent(ctx, auditapp.AuditContext{TenantID: org, ActorEmail: auditapp.PlatformActor, UserAgent: "browser"},
		auditapp.NewSuccessEvent("tenant.suspended", "tenant", org)); err != nil {
		t.Fatal(err)
	}
	var ip, browser *string
	if err := g.db.QueryRowContext(g.t.Context(), `SELECT actor_ip::text, actor_agent FROM audit_logs WHERE tenant_id = $1 AND action = 'tenant.suspended'`, org).Scan(&ip, &browser); err != nil {
		t.Fatal(err)
	}
	if ip != nil && *ip != "" || browser != nil && *browser != "" {
		t.Errorf("address %v, browser %v", ip, browser)
	}
}

// organizationWrites says for every console route that changes one organization
// how the organization learns of it. A new route needs a line here.
var organizationWrites = map[string]string{
	"PUT /limits/{key}":                "setting",
	"DELETE /limits/{key}":             "setting",
	"PUT /modules/{module_id}/deny":    "setting",
	"DELETE /modules/{module_id}/deny": "setting",
	"PUT /ai-budget":                   "setting",
	"DELETE /ai-budget":                "setting",
	"PUT /shared-sensors":              "setting",
	"PUT /scan-approval-policy":        "setting",
	"PUT /idle/policy":                 "own action: tenant.idle_policy_changed",
	"POST /suspend":                    "own action: tenant.suspended",
	"POST /unsuspend":                  "own action: tenant.unsuspended",

	// Who can sign in and who joins: entries of the member, sign-in and
	// audit-chain actions, written by those handlers.
	"POST /users":                                    "own action: member.added",
	"POST /owner-invitation/resend":                  "own action: member.owner_invitation_resent",
	"DELETE /owner-invitation":                       "own action: member.owner_invitation_canceled",
	"POST /audit-chain/rebaseline":                   "own action: audit chain",
	"PUT /sso/enforcement":                           "own action: sign-in",
	"PUT /sso/saml":                                  "own action: sign-in",
	"DELETE /sso/saml":                               "own action: sign-in",
	"POST /sso/identity-providers":                   "own action: sign-in",
	"PUT /sso/identity-providers/{id}":               "own action: sign-in",
	"DELETE /sso/identity-providers/{id}":            "own action: sign-in",
	"POST /sso/verified-domains":                     "own action: sign-in",
	"PATCH /sso/verified-domains/{id}":               "own action: sign-in",
	"DELETE /sso/verified-domains/{id}":              "own action: sign-in",
	"POST /sso/verified-domains/{id}/verify":         "own action: sign-in",
	"POST /sso/connections/{connection_id}/turn-off": "own action: sso.connection_turned_off",
	"POST /sso/lock":                                 "own action: sso.locked",
	"POST /sso/unlock":                               "own action: sso.unlocked",

	// These change no setting of the organization.
	"POST /sso/saml/address":            "nothing changes: reserves the address of a connection not saved yet",
	"POST /sso/saml/idp-metadata":       "nothing changes: reads a document for the form",
	"POST /sso/saml-tests":              "nothing changes: a test sign-in",
	"POST /sso/identity-provider-tests": "nothing changes: a test sign-in",
	"POST /sso/entra-directory":         "nothing changes: a lookup for the form",
	"POST /dashboard-data/rebuild":      "nothing changes: figures are computed again",
	"POST /purge":                       "the organization and its log are deleted",
}

func TestPlatformChange_EveryOrganizationWriteIsClassified(t *testing.T) {
	const prefix = " /api/v1/admin/tenants/{tenantId}"
	seen := map[string]bool{}
	for route := range adminRoutePermissions {
		method, path, ok := strings.Cut(route, prefix)
		if !ok || method == http.MethodGet {
			continue
		}
		seen[method+" "+path] = true
		if organizationWrites[method+" "+path] == "" {
			t.Errorf("%s: say how the organization learns of it", route)
		}
	}
	for route := range organizationWrites {
		if !seen[route] {
			t.Errorf("%s is no longer a route", route)
		}
	}
}
