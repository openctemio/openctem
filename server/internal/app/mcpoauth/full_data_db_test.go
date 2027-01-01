package mcpoauth_test

// A connection of an AI application reads what its person may read: the role
// is read at every request, an approval by a person who reads all data needs a
// fresh step-up, and a connection made before stays narrow until its person
// widens it.
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"errors"
	"slices"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
)

// fullRoles says who holds a full-data role (a custom role such as a global
// reader; owners and administrators are covered by HeldPermissions).
type fullRoles map[string]bool

func (fullRoles) MayActNow(context.Context, shared.ID, shared.ID) (bool, error) { return true, nil }

func (f fullRoles) HasFullDataRole(_ context.Context, tenantID, userID shared.ID) (bool, error) {
	return f[tenantID.String()+"/"+userID.String()], nil
}

// set grants or removes the role of user in tenant.
func (f fullRoles) set(tenant string, user shared.ID, v bool) { f[tenant+"/"+user.String()] = v }

// stepGate is the step-up check: err is what a stale session gets.
type stepGate struct {
	err error
	// on is the organization the gate was told the act lands in.
	on string
}

func (g *stepGate) RequireRecentAuth(ctx context.Context, _ string) error {
	g.on = stepup.ActedOn(ctx)
	return g.err
}

// auditRec records the audit events of the service.
type auditRec struct{ events []auditapp.AuditEvent }

func (a *auditRec) LogEvent(_ context.Context, _ auditapp.AuditContext, e auditapp.AuditEvent) error {
	a.events = append(a.events, e)
	return nil
}

func (a *auditRec) find(action auditdom.Action) *auditapp.AuditEvent {
	for i := range a.events {
		if a.events[i].Action == action {
			return &a.events[i]
		}
	}
	return nil
}

type fullDataEnv struct {
	*harness
	roles fullRoles
	gate  *stepGate
	audit *auditRec
}

func newFullDataEnv(t *testing.T) *fullDataEnv {
	t.Helper()
	h := newHarness(t)
	e := &fullDataEnv{harness: h, roles: fullRoles{}, gate: &stepGate{}, audit: &auditRec{}}
	cfg := h.cfg
	cfg.FullData, cfg.Audit = e.roles, e.audit
	team := func(roles ...string) func(context.Context, shared.ID, shared.ID) (bool, error) {
		return func(ctx context.Context, tenantID, userID shared.ID) (bool, error) {
			var role string
			if err := h.db.QueryRowContext(ctx, `SELECT role FROM tenant_members WHERE tenant_id = $1 AND user_id = $2`,
				tenantID.String(), userID.String()).Scan(&role); err != nil {
				return false, err
			}
			return slices.Contains(roles, role), nil
		}
	}
	cfg.Roles = mcpoauth.TeamRoles{Admin: team("owner", "admin"), Owner: team("owner")}
	svc, err := mcpoauth.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	svc.SetStepUpGate(e.gate)
	h.svc = svc
	return e
}

func mustStart(t *testing.T, h *harness) shared.ID {
	t.Helper()
	id, aerr := h.svc.StartAuthorization(context.Background(), authorizeQuery(nil))
	if aerr != nil {
		t.Fatal(aerr)
	}
	return id
}

func (e *fullDataEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.db.QueryRowContext(e.t.Context(), q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// connect signs user in with the browser and returns the tokens.
func (e *fullDataEnv) connect(user shared.ID) *mcpoauth.TokenResponse {
	e.t.Helper()
	tok, oerr := e.exchange(e.approve(user, e.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		e.t.Fatal(oerr)
	}
	return tok
}

func (e *fullDataEnv) principalOf(token string) *mcpoauth.Principal {
	e.t.Helper()
	p, err := e.principal(token)
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

// makeOld turns a grant into one a server of before made.
func (e *fullDataEnv) makeOld(grant string, fullData bool) {
	e.exec(`UPDATE mcp_oauth_grants SET reach_follows_person = false, reach_wide_seen = false, full_data = $2 WHERE id = $1`, grant, fullData)
}

func TestConsentStatesTheReach(t *testing.T) {
	e := newFullDataEnv(t)
	tenant := shared.MustIDFromString(e.tenant)
	owner := e.member(e.tenant, "owner")
	reader := e.member(e.tenant, "member", "findings:read")
	e.roles.set(e.tenant, reader, true)
	plain := e.member(e.tenant, "member", "findings:read")
	for name, tc := range map[string]struct {
		user shared.ID
		all  bool
	}{"owner": {owner, true}, "custom full-data role": {reader, true}, "member": {plain, false}} {
		view, err := e.svc.ConsentRequest(context.Background(), mustStart(t, e.harness), tc.user, tenant)
		if err != nil {
			t.Fatal(name, err)
		}
		if view.FullDataAvailable || view.Reach != mcpoauth.ReachFollowsPerson || view.ReadsAllData != tc.all {
			t.Errorf("%s: choice %v reach %q all %v", name, view.FullDataAvailable, view.Reach, view.ReadsAllData)
		}
	}
}

// Both sign-in ways: a person who reads all data approves only with a fresh
// sign-in, so a session or a terminal code of somebody else gets nothing.
func TestApprovalByAPersonWhoReadsAllNeedsStepUp(t *testing.T) {
	e := newFullDataEnv(t)
	ctx := context.Background()
	tenant := shared.MustIDFromString(e.tenant)
	owner := e.member(e.tenant, "owner")
	plain := e.member(e.tenant, "member", "findings:read")
	device := func(user shared.ID, ip string) error {
		resp := e.startDevice(mcpoauthdom.DeviceClientID, ip)
		id, err := e.svc.EnterUserCode(ctx, resp.UserCode, user, tenant)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.svc.Approve(ctx, id, user, tenant, mcpoauth.Actor{})
		return err
	}
	browser := func(user shared.ID) error {
		_, err := e.svc.Approve(ctx, mustStart(t, e.harness), user, tenant, mcpoauth.Actor{})
		return err
	}

	stale := errors.New("step-up required")
	e.gate.err = stale
	for name, err := range map[string]error{"browser": browser(owner), "device": device(owner, "203.0.113.31")} {
		if !errors.Is(err, stale) {
			t.Errorf("%s: a stale session approved: %v", name, err)
		}
	}
	// The step-up asked for is the one of the organization chosen on the
	// consent screen, which need not be the session's.
	if e.gate.on != e.tenant {
		t.Fatalf("the step-up gate was asked about %q, want %q", e.gate.on, e.tenant)
	}
	if n := e.count(`SELECT count(*) FROM mcp_oauth_requests WHERE status = 'approved' AND user_id = $1`, owner.String()); n != 0 {
		t.Fatalf("%d requests approved after a refused step-up", n)
	}
	if e.audit.find(auditdom.ActionMCPFullDataAllowed) != nil {
		t.Fatal("a refused approval was audited as allowed")
	}
	// A person who reads only what is given to them needs no extra one here.
	if err := browser(plain); err != nil {
		t.Fatalf("plain member: %v", err)
	}
	e.svc.SetStepUpGate(nil)
	if err := browser(owner); !errors.Is(err, mcpoauth.ErrFullDataStepUp) {
		t.Fatalf("approved with no step-up check wired: %v", err)
	}
	e.svc.SetStepUpGate(&stepGate{})
	if err := device(owner, "203.0.113.32"); err != nil {
		t.Fatalf("fresh step-up: %v", err)
	}
}

func TestDeviceSignInReadsWhatItsPersonReads(t *testing.T) {
	e := newFullDataEnv(t)
	ctx := context.Background()
	tenant := shared.MustIDFromString(e.tenant)
	owner := e.member(e.tenant, "owner")
	resp := e.startDevice(mcpoauthdom.DeviceClientID, "203.0.113.33")
	id, err := e.svc.EnterUserCode(ctx, resp.UserCode, owner, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Approve(ctx, id, owner, tenant, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	tok, oerr := e.pollAfterInterval(resp.DeviceCode, mcpoauthdom.DeviceClientID)
	if oerr != nil {
		t.Fatal(oerr)
	}
	p := e.principalOf(tok.AccessToken)
	if !p.FullData || !p.FollowsPerson || !p.Admin || !p.Owner || p.Flow != mcpoauthdom.FlowDevice {
		t.Fatalf("principal %+v", p)
	}
}

func TestReachFollowsTheRole(t *testing.T) {
	e := newFullDataEnv(t)
	tenant := shared.MustIDFromString(e.tenant)
	reader := e.member(e.tenant, "member", "findings:read")
	e.roles.set(e.tenant, reader, true)
	tok := e.connect(reader)
	if a := e.audit.find(auditdom.ActionMCPFullDataAllowed); a == nil || a.Metadata["client_host"] != "assistant.example" {
		t.Fatalf("approval audit: %+v", a)
	}
	// One lifetime for every connection.
	if tok.ExpiresIn != int(mcpoauthdom.AccessTokenTTL.Seconds()) {
		t.Fatalf("access token life %ds", tok.ExpiresIn)
	}
	// An older server reads full_data = false: the narrower kind.
	if n := e.count(`SELECT count(*) FROM mcp_oauth_grants WHERE user_id = $1 AND reach_follows_person AND NOT full_data`, reader.String()); n != 1 {
		t.Fatalf("grant not stored as following: %d", n)
	}
	if p := e.principalOf(tok.AccessToken); !p.FullData || p.Admin || p.Owner {
		t.Fatalf("principal %+v", p)
	}
	mine, _ := e.svc.ListConnections(context.Background(), tenant, &reader)
	if len(mine) != 1 || !mine[0].FullData || !mine[0].FollowsPerson {
		t.Fatalf("connection list %+v", mine)
	}

	// The role is removed: the very next request is narrow; the token works.
	e.roles.set(e.tenant, reader, false)
	if p := e.principalOf(tok.AccessToken); p.FullData || !p.FollowsPerson {
		t.Fatalf("after role loss: %+v", p)
	}
	next, oerr := e.refresh(tok.RefreshToken, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	rm := e.audit.find(auditdom.ActionMCPFullDataRemoved)
	if rm == nil || rm.Metadata["reason"] != "role_lost" {
		t.Fatalf("role loss audit: %+v", rm)
	}
	before := len(e.audit.events)
	next, oerr = e.refresh(next.RefreshToken, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	for _, ev := range e.audit.events[before:] {
		if ev.Action == auditdom.ActionMCPFullDataRemoved {
			t.Fatal("role loss audited twice")
		}
	}
	// The role comes back, and with it the reach.
	e.roles.set(e.tenant, reader, true)
	if p := e.principalOf(next.AccessToken); !p.FullData {
		t.Fatal("regained role does not restore the reach")
	}
}

// A person who reads little when they approve reads more once their role
// does, and less again after, with one audit record of the loss.
func TestReachGrowsAndShrinksWithTheRole(t *testing.T) {
	e := newFullDataEnv(t)
	user := e.member(e.tenant, "member", "findings:read")
	tok := e.connect(user)
	if p := e.principalOf(tok.AccessToken); p.FullData || !p.FollowsPerson {
		t.Fatalf("at approval: %+v", p)
	}
	e.exec(`UPDATE tenant_members SET role = 'admin' WHERE user_id = $1 AND tenant_id = $2`, user.String(), e.tenant)
	delete(e.held, user.String())
	if p := e.principalOf(tok.AccessToken); !p.FullData || !p.Admin {
		t.Fatalf("made administrator: %+v", p)
	}
	next, oerr := e.refresh(tok.RefreshToken, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	e.exec(`UPDATE tenant_members SET role = 'member' WHERE user_id = $1 AND tenant_id = $2`, user.String(), e.tenant)
	e.held[user.String()] = []string{"findings:read"}
	if p := e.principalOf(next.AccessToken); p.FullData || p.Admin {
		t.Fatalf("made member again: %+v", p)
	}
	for range 2 {
		if next, oerr = e.refresh(next.RefreshToken, nil); oerr != nil {
			t.Fatal(oerr)
		}
	}
	n := 0
	for _, ev := range e.audit.events {
		if ev.Action == auditdom.ActionMCPFullDataRemoved {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("role loss audited %d times", n)
	}
}

// An owner who is made a member loses the owner's reach on the next call.
func TestOwnerReachIsReadFromTheMembership(t *testing.T) {
	e := newFullDataEnv(t)
	owner := e.member(e.tenant, "owner")
	tok := e.connect(owner)
	if p := e.principalOf(tok.AccessToken); !p.Owner || !p.Admin {
		t.Fatalf("principal %+v", p)
	}
	e.exec(`UPDATE tenant_members SET role = 'admin' WHERE user_id = $1 AND tenant_id = $2`, owner.String(), e.tenant)
	if p := e.principalOf(tok.AccessToken); p.Owner || !p.Admin || !p.FullData {
		t.Fatalf("demoted to administrator: %+v", p)
	}
}

func TestOldNarrowConnectionWidensOnlyByItsPerson(t *testing.T) {
	e := newFullDataEnv(t)
	ctx := context.Background()
	tenant := shared.MustIDFromString(e.tenant)
	user := e.member(e.tenant, "member", "findings:read")
	admin := e.member(e.tenant, "owner")
	e.roles.set(e.tenant, user, true)
	tok := e.connect(user)
	grant := shared.MustIDFromString(e.principalOf(tok.AccessToken).GrantID)
	e.makeOld(grant.String(), false)

	// It does not widen by itself, not even at a refresh.
	next, oerr := e.refresh(tok.RefreshToken, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	if p := e.principalOf(next.AccessToken); p.FullData || p.FollowsPerson {
		t.Fatalf("an old connection widened itself: %+v", p)
	}

	if err := e.svc.WidenConnection(ctx, tenant, grant, admin, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("an administrator widened another person's: %v", err)
	}
	if err := e.svc.WidenConnection(ctx, shared.MustIDFromString(e.other), grant, user, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("widened through another organization: %v", err)
	}
	stale := errors.New("step-up required")
	e.gate.err = stale
	if err := e.svc.WidenConnection(ctx, tenant, grant, user, mcpoauth.Actor{}); !errors.Is(err, stale) {
		t.Fatalf("a stale session widened: %v", err)
	}
	if e.gate.on != e.tenant {
		t.Fatalf("widening asked about %q, want %q", e.gate.on, e.tenant)
	}
	e.gate.err = nil
	e.roles.set(e.tenant, user, false)
	if err := e.svc.WidenConnection(ctx, tenant, grant, user, mcpoauth.Actor{}); !errors.Is(err, mcpoauth.ErrNothingToWiden) {
		t.Fatalf("nothing to widen: %v", err)
	}
	e.roles.set(e.tenant, user, true)
	if e.audit.find(auditdom.ActionMCPReachWidened) != nil {
		t.Fatal("a refused widening was audited")
	}
	if err := e.svc.WidenConnection(ctx, tenant, grant, user, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if p := e.principalOf(next.AccessToken); !p.FullData || !p.FollowsPerson {
		t.Fatalf("after widening: %+v", p)
	}
	if a := e.audit.find(auditdom.ActionMCPReachWidened); a == nil || a.Metadata["user_id"] != user.String() {
		t.Fatalf("widening audit: %+v", a)
	}
}

func TestOldFullDataConnectionStillReadsAll(t *testing.T) {
	e := newFullDataEnv(t)
	owner := e.member(e.tenant, "owner")
	tok := e.connect(owner)
	e.makeOld(e.principalOf(tok.AccessToken).GrantID, true)
	if p := e.principalOf(tok.AccessToken); !p.FullData || !p.FollowsPerson {
		t.Fatalf("principal %+v", p)
	}
}

func TestReachCanBeNarrowedAndRevoked(t *testing.T) {
	e := newFullDataEnv(t)
	ctx := context.Background()
	tenant := shared.MustIDFromString(e.tenant)
	owner := e.member(e.tenant, "owner")
	admin := e.member(e.tenant, "admin")
	other := e.member(e.tenant, "owner")
	tok := e.connect(owner)
	grant := shared.MustIDFromString(e.principalOf(tok.AccessToken).GrantID)

	// Someone else's grant, and another organization's, are not found.
	if err := e.svc.ScopeConnection(ctx, tenant, grant, other, false, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("another person narrowed the grant: %v", err)
	}
	if err := e.svc.ScopeConnection(ctx, shared.MustIDFromString(e.other), grant, admin, true, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("cross-organization narrowing: %v", err)
	}
	if !e.principalOf(tok.AccessToken).FullData {
		t.Fatal("refused narrowing changed the grant")
	}
	// An organization administrator narrows it; the token keeps working.
	if err := e.svc.ScopeConnection(ctx, tenant, grant, admin, true, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if p := e.principalOf(tok.AccessToken); p.FullData || p.FollowsPerson {
		t.Fatalf("after narrowing: %+v", p)
	}
	if rm := e.audit.find(auditdom.ActionMCPFullDataRemoved); rm == nil || rm.Metadata["user_id"] != owner.String() {
		t.Fatalf("narrowing audit: %+v", rm)
	}
	// Its person can widen it again, with a fresh step-up, audited.
	stale := errors.New("step-up required")
	e.gate.err = stale
	if err := e.svc.WidenConnection(ctx, tenant, grant, owner, mcpoauth.Actor{}); !errors.Is(err, stale) {
		t.Fatalf("widened with a stale session: %v", err)
	}
	e.gate.err = nil
	if err := e.svc.WidenConnection(ctx, tenant, grant, owner, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if !e.principalOf(tok.AccessToken).FullData || e.audit.find(auditdom.ActionMCPReachWidened) == nil {
		t.Fatal("widening after an administrator narrowed it: not applied or not audited")
	}
	if err := e.svc.RevokeConnection(ctx, tenant, grant, owner, false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.principal(tok.AccessToken); err == nil {
		t.Fatal("revoked grant still works")
	}
}

func TestReachIsPerOrganization(t *testing.T) {
	e := newFullDataEnv(t)
	ctx := context.Background()
	// Full-data role in the first organization only; a plain member in the other.
	user := e.member(e.tenant, "member", "findings:read")
	e.roles.set(e.tenant, user, true)
	e.join(e.other, user.String(), "member")
	tok := e.connect(user)
	if list, _ := e.svc.ListConnections(ctx, shared.MustIDFromString(e.other), nil); len(list) != 0 {
		t.Fatalf("the other organization lists %d connections", len(list))
	}
	if p := e.principalOf(tok.AccessToken); p.TenantID != e.tenant || !p.FullData {
		t.Fatalf("principal %+v", p)
	}
	view, err := e.svc.ConsentRequest(ctx, mustStart(t, e.harness), user, shared.MustIDFromString(e.other))
	if err != nil || view.ReadsAllData {
		t.Fatalf("all data stated where the role is not held: %+v %v", view, err)
	}
}
