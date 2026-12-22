package routes

// The optional second approval of opening private network ranges and giving a
// platform role, over the real console routes and a migrated database
// (docs/specs/optional-second-approval.md).

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminconsole"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/app/platformrole"
	"github.com/openctemio/openctem/server/internal/app/privatedestinations"
	"github.com/openctemio/openctem/server/internal/app/secondapprovalpolicy"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The one-owner scenarios (R5, R6, R8) are in the handler tests: the shared
// test database may hold other active owners, and they decide who "another
// owner" is.

const (
	netsPath    = "/api/v1/admin/settings/private-destinations"
	settingPath = "/api/v1/admin/settings/second-approval"
	why         = "self-managed tracker on the office network"
)

type rosterLog struct {
	mu   sync.Mutex
	list []string
}

func (r *rosterLog) NotifyRosterChange(_ context.Context, _ *admin.AdminUser, _, summary, _, _ string) {
	r.mu.Lock()
	r.list = append(r.list, summary)
	r.mu.Unlock()
}

func (r *rosterLog) all() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.list, "\n")
}

// four is the harness of these tests: two platform owners, a read-only
// administrator, and what was told to the other administrators.
type four struct {
	*chainHarness
	approvals            *adminapproval.Service
	owner, second, staff *consoleAdmin
	notices              *cst.Notifier
	roster               *rosterLog
}

func newFour(t *testing.T) *four {
	t.Helper()
	f := &four{notices: &cst.Notifier{}, roster: &rosterLog{}}
	f.chainHarness = newChainHarness(t, func(hs *Handlers, db *postgres.DB, console *adminconsole.Service) {
		log := logger.NewNop()
		audit := postgres.NewAuditLogRepository(db)
		admins := postgres.NewAdminRepository(db)
		f.approvals = adminapproval.NewService(postgres.NewAdminApprovalRepository(db), admins, audit, log)
		recorder := consolesetting.NewRecorder(audit, f.notices, "OpenCTEM", nil)
		repo := postgres.NewPlatformSettingRepository(db)
		nets := privatedestinations.NewService(repo, recorder, nil)
		f.approvals.SetNetworksDescriber(nets.DescribeOpening)
		policy := secondapprovalpolicy.NewService(repo, recorder, log)
		ps := handler.NewAdminPlatformSettingsHandler(admins, log).WithApprovals(f.approvals)
		ps.PrivateDestinations, ps.SecondApproval = nets, policy
		hs.AdminPlatformSettings = ps
		roles := postgres.NewPlatformRoleRepository(db)
		hs.AdminAuthMiddleware = middleware.NewAdminAuthMiddleware(console, log).WithPlatformRoles(roles)
		hs.AdminPlatformRole = handler.NewAdminPlatformRoleHandler(platformrole.NewService(roles, admins, f.roster, log), log).
			WithApprovals(f.approvals).WithSecondApprovalSetting(policy)
		hs.AdminApproval = handler.NewAdminApprovalHandler(f.approvals, log)
		hs.AdminUser = handler.NewAdminUserHandler(admins, log)
	})
	reset := func() {
		f.exec(`DELETE FROM platform_settings WHERE key = ANY($1)`, pq.Array([]string{privatedestinations.SettingKey, secondapprovalpolicy.SettingKey}))
		_ = httpsec.SetConsolePrivateCIDRs(nil)
	}
	reset()
	t.Cleanup(reset)
	f.owner, f.second, f.staff = f.newAdmin(admin.AdminRoleSuperAdmin), f.newAdmin(admin.AdminRoleSuperAdmin), f.newAdmin(admin.AdminRoleReadonly)
	f.owner.verify()
	f.owner.autoStepUp = true
	t.Cleanup(func() {
		f.exec(`DELETE FROM admin_approvals WHERE requested_by = ANY($1)`, pq.Array([]string{f.owner.a.ID().String(), f.second.a.ID().String()}))
	})
	return f
}

// approve has the second owner approve what the first asks for.
func (f *four) approve(action admin.ApprovalAction, target string) {
	f.t.Helper()
	ctx := context.Background()
	a, err := f.approvals.Request(ctx, f.owner.a, action, target, "ticket 42", adminconsole.ClientInfo{})
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := f.approvals.Approve(ctx, f.owner.a, a.ID, "", adminconsole.ClientInfo{}); err == nil {
		f.t.Fatal("the requester approved their own request")
	}
	if _, err := f.approvals.Approve(ctx, f.second.a, a.ID, "", adminconsole.ClientInfo{}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *four) saveRanges(version int, reason string, ranges ...string) (int, string) {
	list := make([]map[string]string, 0, len(ranges))
	for _, r := range ranges {
		list = append(list, map[string]string{"cidr": r})
	}
	return f.owner.do(http.MethodPut, netsPath, map[string]any{"ranges": list, "reason": reason, "version": version}, true)
}

func (f *four) setting(enabled bool, version int, reason string) (int, string) {
	return f.owner.do(http.MethodPut, settingPath, map[string]any{"enabled": enabled, "reason": reason, "version": version}, true)
}

func (f *four) turnOn() {
	f.t.Helper()
	if code, body := f.setting(true, 0, "two owners now, ticket 7"); code != http.StatusOK || !strings.Contains(body, `"enabled":true`) {
		f.t.Fatalf("turn on: %d %s", code, body)
	}
}

func (f *four) rolePath() string {
	return "/api/v1/admin/users/" + f.staff.a.ID().String() + "/platform-roles"
}

func (f *four) give(role string) (int, string) {
	return f.owner.do(http.MethodPost, f.rolePath(), map[string]string{"role": role, "reason": "New support engineer, ticket 42"}, true)
}

func (f *four) take(role string) (int, string) {
	return f.owner.do(http.MethodDelete, f.rolePath()+"/"+role, map[string]string{"reason": "Moved to another team, ticket 43"}, true)
}

func (f *four) blocked(ip string) bool { return httpsec.IsIPBlocked(net.ParseIP(ip)) }

func (f *four) required(what string, code int, body string) {
	f.t.Helper()
	if code != http.StatusPreconditionRequired || !strings.Contains(body, string(handler.CodeSecondApprovalRequired)) {
		f.t.Fatalf("%s: %d %s, want 428", what, code, body)
	}
}

func (f *four) auditCount(action string) int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_audit_logs WHERE action = $1`, action).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *four) roleGiven() int {
	f.t.Helper()
	var n int
	if err := f.db.QueryRowContext(context.Background(), `SELECT count(*) FROM admin_audit_logs WHERE action = $1 AND resource_id = $2`,
		platformrole.ActionAssigned, f.staff.a.ID().String()).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// Scenario 1 (R1, R7, R9): nothing stored means off. Both changes work at once
// and the other administrators are told the ranges and the role.
func TestSecondApproval_OffByDefault_DB(t *testing.T) {
	f := newFour(t)
	code, body := f.owner.do(http.MethodGet, settingPath, nil, false)
	if code != http.StatusOK || !strings.Contains(body, `"enabled":false`) || !strings.Contains(body, `"source":"default"`) || !strings.Contains(body, `"can_enable":true`) {
		t.Fatalf("default: %d %s", code, body)
	}
	gate := f.auditCount(adminapproval.ActionSingleAdmin) + f.auditCount(adminapproval.ActionUsed)
	if code, body = f.saveRanges(0, why, "10.9.0.0/16"); code != http.StatusOK || f.blocked("10.9.1.1") {
		t.Fatalf("open with the setting off: %d %s", code, body)
	}
	if all := f.notices.All(); !strings.Contains(all, "Added: 10.9.0.0/16") || !strings.Contains(all, why) {
		t.Fatalf("the other administrators were not told the range:\n%s", all)
	}
	if code, body = f.give("support"); code != http.StatusNoContent {
		t.Fatalf("give a role with the setting off: %d %s", code, body)
	}
	if all := f.roster.all(); !strings.Contains(all, f.staff.a.Email()) || !strings.Contains(all, "Support") || !strings.Contains(all, "New support engineer") {
		t.Fatalf("the other administrators were not told the role:\n%s", all)
	}
	if f.auditCount(adminapproval.ActionSingleAdmin)+f.auditCount(adminapproval.ActionUsed) != gate {
		t.Fatal("the approval gate ran with the setting off")
	}
	// Closing and taking away: one person, still announced.
	if code, body = f.saveRanges(1, why); code != http.StatusOK || !f.blocked("10.9.1.1") || !strings.Contains(f.notices.All(), "Removed: 10.9.0.0/16") {
		t.Fatalf("close: %d %s", code, body)
	}
	if code, body = f.take("support"); code != http.StatusNoContent || !strings.Contains(f.roster.all(), "was taken from") {
		t.Fatalf("take the role: %d %s", code, body)
	}
}

// Scenarios 2, 3, 4, 5, 8, 9 (R2, R4): with the setting on, a range that opens
// something closed needs the approval of exactly that list.
func TestSecondApproval_Ranges_DB(t *testing.T) {
	f := newFour(t)
	f.turnOn()
	// 2: asked, nothing opened.
	code, body := f.saveRanges(0, why, "10.9.0.0/16")
	f.required("open a range", code, body)
	var refusal struct {
		Details handler.SecondApprovalDetails `json:"details"`
	}
	_ = json.Unmarshal([]byte(body), &refusal)
	if refusal.Details.Action != string(admin.ApprovalPrivateNetworksOpen) || refusal.Details.Target != admin.PrivateNetworksTarget([]string{"10.9.0.0/16"}) {
		t.Fatalf("refusal details: %s", body)
	}
	if !f.blocked("10.9.1.1") {
		t.Fatal("the range opened without the approval")
	}
	// 3: an approval covers only what was asked.
	f.approve(admin.ApprovalPrivateNetworksOpen, admin.PrivateNetworksTarget([]string{"10.9.0.0/16"}))
	code, body = f.saveRanges(0, why, "10.9.0.0/16", "10.8.0.0/16")
	f.required("open more than was approved", code, body)
	if code, body = f.saveRanges(0, why, "10.9.0.0/16"); code != http.StatusOK || f.blocked("10.9.1.1") {
		t.Fatalf("open the approved range: %d %s", code, body)
	}
	// 8: used once.
	if code, body = f.saveRanges(1, why); code != http.StatusOK {
		t.Fatalf("close: %d %s", code, body)
	}
	code, body = f.saveRanges(2, why, "10.9.0.0/16")
	f.required("reopen with the spent approval", code, body)
	// 4: inside an open range, then narrowed: nothing to approve.
	f.approve(admin.ApprovalPrivateNetworksOpen, admin.PrivateNetworksTarget([]string{"10.9.0.0/16"}))
	if code, body = f.saveRanges(2, why, "10.9.0.0/16"); code != http.StatusOK {
		t.Fatalf("reopen: %d %s", code, body)
	}
	if code, body = f.saveRanges(3, why, "10.9.0.0/16", "10.9.4.0/24"); code != http.StatusOK {
		t.Fatalf("inside an open range: %d %s", code, body)
	}
	if code, body = f.saveRanges(4, why, "10.9.4.0/24"); code != http.StatusOK {
		t.Fatalf("narrow: %d %s", code, body)
	}
	// 5: widening asks for the wider range, and says what is open already.
	code, body = f.saveRanges(5, why, "10.9.0.0/16")
	f.required("widen", code, body)
	if f.blocked("10.9.4.1") || !f.blocked("10.9.9.9") {
		t.Fatal("until approved 10.9.4.0/24 stays open and the rest stays closed")
	}
	_ = json.Unmarshal([]byte(body), &refusal)
	if refusal.Details.Target != admin.PrivateNetworksTarget([]string{"10.9.0.0/16"}) || !strings.Contains(refusal.Details.TargetLabel, "10.9.0.0/16") ||
		!strings.Contains(refusal.Details.TargetLabel, "open already: 10.9.4.0/24") {
		t.Fatalf("the approver is not shown what is open already: %s", body)
	}
	// 4 (two halves cover the whole): needs none.
	if code, body = f.saveRanges(5, why, "10.9.4.0/25", "10.9.4.128/25"); code != http.StatusOK {
		t.Fatalf("split: %d %s", code, body)
	}
	if code, body = f.saveRanges(6, why, "10.9.4.0/25", "10.9.4.128/25", "10.9.4.0/24"); code != http.StatusOK {
		t.Fatalf("covered together: %d %s", code, body)
	}
	// 9: closing never asks.
	if code, body = f.saveRanges(7, why); code != http.StatusOK {
		t.Fatalf("close: %d %s", code, body)
	}
}

// Scenarios 3, 6, 8, 9 (R3, R4) for roles.
func TestSecondApproval_Roles_DB(t *testing.T) {
	f := newFour(t)
	f.turnOn()
	code, body := f.give("support")
	f.required("give a role", code, body)
	if f.roleGiven() != 0 {
		t.Fatal("a role was given without the approval")
	}
	f.approve(admin.ApprovalPlatformRoleAssign, admin.PlatformRoleTarget(f.second.a.ID(), "support"))
	code, body = f.give("support")
	f.required("an approval for another person", code, body)
	f.approve(admin.ApprovalPlatformRoleAssign, admin.PlatformRoleTarget(f.staff.a.ID(), "operator"))
	code, body = f.give("support")
	f.required("an approval for another role", code, body)
	f.approve(admin.ApprovalPlatformRoleAssign, admin.PlatformRoleTarget(f.staff.a.ID(), "support"))
	if code, body = f.give("support"); code != http.StatusNoContent {
		t.Fatalf("give the approved role: %d %s", code, body)
	}
	if !strings.Contains(f.roster.all(), "Support") {
		t.Fatalf("the role was not announced: %s", f.roster.all())
	}
	// 9: taking away never asks. 8: the approval was used up.
	if code, body = f.take("support"); code != http.StatusNoContent {
		t.Fatalf("take the role: %d %s", code, body)
	}
	code, body = f.give("support")
	f.required("give it again with the spent approval", code, body)
	// 6: a role that allows strictly less than the person holds needs none.
	f.exec(`UPDATE admin_users SET role = 'ops_admin' WHERE id = $1`, f.staff.a.ID().String())
	if code, body = f.give("billing"); code != http.StatusNoContent {
		t.Fatalf("a role inside what the person holds: %d %s", code, body)
	}
	code, body = f.give("security_auditor")
	f.required("a role that adds something", code, body)
}

// Scenarios 10, 11, 13 (R5, R6): who may change the setting, turning it on and
// off.
func TestSecondApproval_Setting_DB(t *testing.T) {
	f := newFour(t)
	// 13: refusals first.
	f.staff.verify()
	if code, body := f.staff.do(http.MethodPut, settingPath, map[string]any{"enabled": true, "reason": why, "version": 0}, true); code != http.StatusForbidden {
		t.Fatalf("a read-only administrator: %d %s, want 403", code, body)
	}
	if code, body := f.staff.do(http.MethodGet, settingPath, nil, false); code != http.StatusOK {
		t.Fatalf("a read-only administrator may read it: %d %s", code, body)
	}
	org := f.organization(0)
	if code := f.raw(http.MethodPut, settingPath, map[string]string{"Authorization": "Bearer " + f.tenantToken(org, "owner")}); code != http.StatusUnauthorized {
		t.Fatalf("an organization's token: %d, want 401", code)
	}
	if code, body := f.setting(true, 0, " "); code != http.StatusBadRequest {
		t.Fatalf("no reason: %d %s, want 400", code, body)
	}
	f.turnOn()
	// 11: turning off asks; saving off over off asks nothing.
	code, body := f.setting(false, 1, why)
	f.required("turn off", code, body)
	if !strings.Contains(body, string(admin.ApprovalSecondApprovalOff)) {
		t.Fatalf("the refusal does not name the action: %s", body)
	}
	if _, b := f.owner.do(http.MethodGet, settingPath, nil, false); !strings.Contains(b, `"enabled":true`) {
		t.Fatalf("it turned off without the approval: %s", b)
	}
	f.approve(admin.ApprovalSecondApprovalOff, "off")
	if code, body = f.setting(false, 1, why); code != http.StatusOK || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("turn off, approved: %d %s", code, body)
	}
	if code, body = f.setting(false, 2, why); code != http.StatusOK {
		t.Fatalf("saving off while it is off and readable asks nothing: %d %s", code, body)
	}
	if !strings.Contains(f.notices.All(), "Second approval of private networks and platform roles") {
		t.Fatalf("a change of the setting was not told to the administrators: %s", f.notices.All())
	}
}
