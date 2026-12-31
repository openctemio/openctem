package mcpoauth_test

// The steps of a confirmation (docs/specs/agent-press.md) over a migrated
// database: who may answer it, which version, and how often it runs.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

var commentDigest = mcpoauth.ArgsDigest("add_finding_comment", map[string]any{"finding_id": "f1", "content": "triage note"})

// comment is a proposal to comment on a finding.
func comment(summary string, msg *mcpoauth.SummaryMessage) mcpoauth.Proposal {
	return mcpoauth.Proposal{Tool: "add_finding_comment", Args: json.RawMessage(`{"content":"triage note","finding_id":"f1"}`),
		ArgsDigest: commentDigest, Summary: summary, Message: msg}
}

// pressBench is a member with a connection, and another member.
type pressBench struct {
	t             *testing.T
	h             *harness
	svc           *mcpoauth.Service
	p             *mcpoauth.Principal
	tenant, other shared.ID
	alice, bob    shared.ID
}

func newPressBench(t *testing.T) *pressBench {
	t.Helper()
	h, svc, p, alice := confirmer(t)
	return &pressBench{t: t, h: h, svc: svc, p: p, tenant: shared.MustIDFromString(h.tenant), other: shared.MustIDFromString(h.other),
		alice: alice, bob: h.member(h.tenant, "owner")}
}

// ask stores a and returns it as Alice sees it.
func (b *pressBench) ask(o mcpoauth.Origin, a mcpoauth.Proposal) *mcpoauth.ConfirmationView {
	b.t.Helper()
	pending, err := b.svc.RequestConfirmation(b.t.Context(), o, a, mcpoauth.Actor{})
	if err != nil {
		b.t.Fatal(err)
	}
	if !strings.HasPrefix(pending.URL, issuer+"/mcp/confirm/") || b.svc.ConfirmationPage(o.TenantID.String(), pending.ID) != pending.URL {
		b.t.Errorf("page %q", pending.URL)
	}
	v, err := b.svc.GetConfirmation(b.t.Context(), b.tenant, b.alice, shared.MustIDFromString(pending.ID))
	if err != nil {
		b.t.Fatal(err)
	}
	return v
}

func (b *pressBench) claim(v *mcpoauth.ConfirmationView) error {
	return b.svc.ClaimConfirmation(context.Background(), v, mcpoauth.Actor{})
}

func (b *pressBench) wantNone(what string, err error) {
	b.t.Helper()
	if !errors.Is(err, mcpoauthdom.ErrNotFound) {
		b.t.Errorf("%s: %v, want not found", what, err)
	}
}

func TestArgsDigest_BindsEveryArgument(t *testing.T) {
	if mcpoauth.ArgsDigest("add_finding_comment", map[string]any{"finding_id": "f1", "content": "triage note", "confirmation_id": "x"}) != commentDigest ||
		mcpoauth.ArgsDigest("add_finding_comment", map[string]any{"finding_id": "f1", "content": "other"}) == commentDigest ||
		mcpoauth.ArgsDigest("other_tool", map[string]any{"finding_id": "f1", "content": "triage note"}) == commentDigest {
		t.Error("the digest ignores confirmation_id, and nothing else")
	}
}

func TestConfirmation_IsForItsPersonAndConnection_DB(t *testing.T) {
	b, ctx := newPressBench(t), t.Context()
	v := b.ask(mcpoauth.OriginOf(b.p), comment("Add a comment", nil))
	if v.Summary != "Add a comment" || !v.Waits() || v.GrantID.String() != b.p.GrantID || v.ClientName == "" ||
		string(v.Args) != `{"content":"triage note","finding_id":"f1"}` || v.ArgsDigest != commentDigest || len(v.ViewDigest) != 64 {
		t.Fatalf("stored %+v", v)
	}
	for name, who := range map[string][2]shared.ID{"another member": {b.tenant, b.bob}, "another organization": {b.other, b.alice}} {
		_, err := b.svc.GetConfirmation(ctx, who[0], who[1], v.ID)
		b.wantNone(name+" reads it", err)
		b.wantNone(name+" refuses it", b.svc.DenyConfirmation(ctx, who[0], who[1], v.ID, mcpoauth.Actor{}))
		c := *v
		c.TenantID, c.UserID = who[0], who[1]
		b.wantNone(name+" carries it out", b.claim(&c))
	}
	foreign := *b.p
	foreign.GrantID = shared.NewID().String()
	if _, err := b.svc.ConfirmationStatus(ctx, &foreign, v.ID.String()); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("another connection of the person: %v", err)
	}
	// An API key has nobody to ask.
	if _, err := b.svc.RequestConfirmation(ctx, mcpoauth.Origin{TenantID: b.tenant, UserID: b.alice}, comment("x", nil), mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrConfirmationRequired) {
		t.Errorf("without a connection: %v", err)
	}
}

func TestConfirmation_ResultIsStoredOnce_DB(t *testing.T) {
	b, ctx := newPressBench(t), t.Context()
	v := b.ask(mcpoauth.OriginOf(b.p), comment("Add a comment", nil))
	b.wantNone("a result before it ran", b.svc.SaveConfirmationResult(ctx, b.tenant, v.ID, json.RawMessage(`{}`)))
	if err := b.claim(v); err != nil {
		t.Fatal(err)
	}
	b.wantNone("a result from another organization", b.svc.SaveConfirmationResult(ctx, b.other, v.ID, json.RawMessage(`{}`)))
	// A result the table refuses leaves room for a smaller one.
	for name, answer := range map[string]string{"too large": strings.Repeat("x", 1<<20), "a zero byte": `a\u0000b`} {
		if err := b.svc.SaveConfirmationResult(ctx, b.tenant, v.ID, json.RawMessage(`{"outcome":"done","answer":"`+answer+`"}`)); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	if err := b.svc.SaveConfirmationResult(ctx, b.tenant, v.ID, json.RawMessage(`{"outcome":"done"}`)); err != nil {
		t.Fatal(err)
	}
	b.wantNone("a second result", b.svc.SaveConfirmationResult(ctx, b.tenant, v.ID, json.RawMessage(`{"outcome":"failed"}`)))
	got, err := b.svc.ConfirmationStatus(ctx, b.p, v.ID.String())
	if err != nil || got.Status != mcpoauthdom.ConfirmationUsed || !strings.Contains(string(got.Result), "done") {
		t.Errorf("after it ran: %+v %v", got, err)
	}
}

func TestConfirmation_RefusedOrExpiredNeverRuns_DB(t *testing.T) {
	b := newPressBench(t)
	v := b.ask(mcpoauth.OriginOf(b.p), comment("x", nil))
	if err := b.svc.DenyConfirmation(t.Context(), b.tenant, b.alice, v.ID, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	b.wantNone("refused", b.claim(v))
	v = b.ask(mcpoauth.OriginOf(b.p), comment("x", nil))
	b.h.exec(`UPDATE mcp_action_confirmations SET expires_at = now() - interval '1 minute' WHERE id = $1`, v.ID.String())
	b.wantNone("expired", b.claim(v))
	b.wantNone("expired, refused", b.svc.DenyConfirmation(t.Context(), b.tenant, b.alice, v.ID, mcpoauth.Actor{}))
	_, err := b.svc.ReplaceConfirmation(t.Context(), v, comment("y", nil))
	b.wantNone("expired, replaced", err)
}

func TestConfirmation_AnOlderVersionIsRefused_DB(t *testing.T) {
	b, ctx := newPressBench(t), t.Context()
	two := comment("Two", nil)
	two.Items = json.RawMessage(`[{"id":"1"},{"id":"2"}]`)
	old := b.ask(mcpoauth.OriginOf(b.p), two)
	one := comment("One", &mcpoauth.SummaryMessage{Code: "mcp.change", Params: map[string]any{"count": 1}})
	one.Items = json.RawMessage(`[{"id":"1"}]`)
	now, err := b.svc.ReplaceConfirmation(ctx, old, one)
	if err != nil || now.ViewDigest == old.ViewDigest {
		t.Fatalf("replace: %v", err)
	}
	_, err = b.svc.ReplaceConfirmation(ctx, old, two)
	b.wantNone("an older version replaced", err)
	b.wantNone("an older version carried out", b.claim(old))
	read, err := b.svc.GetConfirmation(ctx, b.tenant, b.alice, old.ID)
	if err != nil || read.Summary != "One" || read.SummaryCode != "mcp.change" || strings.Contains(string(read.Items), `"2"`) ||
		!strings.Contains(string(read.Items), `"1"`) || !read.ExpiresAt.Equal(old.ExpiresAt) || read.ViewDigest != now.ViewDigest {
		t.Errorf("stored %+v %v", read, err)
	}
	if err := b.claim(read); err != nil {
		t.Errorf("the new version: %v", err)
	}
}

// Of presses at the same moment one carries it out.
func TestConfirmation_TwoPressesRunOnce_DB(t *testing.T) {
	b := newPressBench(t)
	for round := range 10 {
		v := b.ask(mcpoauth.OriginOf(b.p), comment("Add a comment", nil))
		const presses = 8
		errs := make([]error, presses)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range presses {
			wg.Go(func() {
				<-start
				errs[i] = b.claim(v)
			})
		}
		close(start)
		wg.Wait()
		ran := 0
		for _, err := range errs {
			if err == nil {
				ran++
			} else {
				b.wantNone("a press too late", err)
			}
		}
		if ran != 1 {
			t.Errorf("round %d: %d presses carried it out", round, ran)
		}
	}
}

type rightsOf func() (bool, []string, error)

func (f rightsOf) HeldPermissions(context.Context, shared.ID, shared.ID) (bool, []string, error) {
	return f()
}

// A press rests on the database alone: what the cache says does not count, and
// nothing takes the place of a read that failed.
func TestPrincipalOfConnection_ReadsPastTheCache_DB(t *testing.T) {
	b := newPressBench(t)
	grant := shared.MustIDFromString(b.p.GrantID)
	press := func(now mcpoauth.HolderPermissions) (*mcpoauth.Principal, error) {
		cfg := b.h.cfg
		cfg.Permissions = rightsOf(func() (bool, []string, error) { return true, nil, nil })
		cfg.PermissionsDB = now
		svc, err := mcpoauth.NewService(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return svc.PrincipalOfConnection(t.Context(), b.tenant, b.alice, grant)
	}
	p, err := press(rightsOf(func() (bool, []string, error) { return false, nil, nil }))
	if err != nil || len(p.Permissions) != 0 || p.HeldAll {
		t.Errorf("no rights in the database: %+v %v", p, err)
	}
	for name, now := range map[string]mcpoauth.HolderPermissions{
		"a failed read": rightsOf(func() (bool, []string, error) { return false, nil, errors.New("no database") }),
		"no reader":     nil,
	} {
		if p, err := press(now); p != nil || !errors.Is(err, mcpoauth.ErrRightsUnread) || errors.Is(err, mcpoauth.ErrInvalidToken) {
			t.Errorf("%s: %+v %v", name, p, err)
		}
	}
}

// What a press may do is what the connection may do at that moment.
func TestPrincipalOfConnection_DB(t *testing.T) {
	b, ctx := newPressBench(t), t.Context()
	grant := shared.MustIDFromString(b.p.GrantID)
	got, err := b.svc.PrincipalOfConnection(ctx, b.tenant, b.alice, grant)
	if err != nil || got.UserID != b.p.UserID || got.ClientID != b.p.ClientID || !slices.Equal(got.Permissions, b.p.Permissions) || got.RunsAtOnce != b.p.RunsAtOnce {
		t.Fatalf("%+v, want %+v: %v", got, b.p, err)
	}
	refused := func(name string, tenant, user, grant shared.ID) {
		t.Helper()
		if _, err := b.svc.PrincipalOfConnection(ctx, tenant, user, grant); !errors.Is(err, mcpoauth.ErrInvalidToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	refused("another member", b.tenant, b.bob, grant)
	refused("another organization", b.other, b.alice, grant)
	refused("unknown", b.tenant, b.alice, shared.NewID())
	// Each of these alone ends it for a press, as it does for its token.
	const (
		connection = ` WHERE id = $1`
		client     = ` WHERE id = (SELECT client_ref FROM mcp_oauth_grants WHERE id = $1)`
		person     = ` WHERE id = (SELECT user_id FROM mcp_oauth_grants WHERE id = $1)`
		membership = ` WHERE (tenant_id, user_id) = (SELECT tenant_id, user_id FROM mcp_oauth_grants WHERE id = $1)`
	)
	for name, set := range map[string][3]string{
		"an ended connection":     {`UPDATE mcp_oauth_grants SET revoked_at = `, `now()`, `NULL` + connection},
		"an expired connection":   {`UPDATE mcp_oauth_grants SET expires_at = `, `now() - interval '1 minute'`, `now() + interval '1 day'` + connection},
		"a connection too old":    {`UPDATE mcp_oauth_grants SET created_at = `, `now() - interval '10 years'`, `now()` + connection},
		"a blocked application":   {`UPDATE mcp_oauth_clients SET blocked_at = `, `now()`, `NULL` + client},
		"a new password":          {`UPDATE users SET credentials_changed_at = `, `clock_timestamp()`, `NULL` + person},
		"a membership that ended": {`UPDATE tenant_members SET status = `, `'suspended'`, `'active'` + membership},
	} {
		where := set[2][strings.Index(set[2], " WHERE "):]
		b.h.exec(set[0]+set[1]+where, b.p.GrantID)
		refused(name, b.tenant, b.alice, grant)
		b.h.exec(set[0]+set[2], b.p.GrantID)
		if _, err := b.svc.PrincipalOfConnection(ctx, b.tenant, b.alice, grant); err != nil {
			t.Fatalf("after %s was put right: %v", name, err)
		}
	}
	// The organization's rules of now: a scope it took away gives nothing, and
	// what it no longer allows at all is refused.
	b.h.policies[b.h.tenant] = tenantdom.MCPSettings{Scopes: []string{"mcp:pentest.read"}}
	got, err = b.svc.PrincipalOfConnection(ctx, b.tenant, b.alice, grant)
	if err != nil || slices.Contains(got.Permissions, "findings:read") || len(got.Permissions) == 0 || !slices.Contains(b.p.Permissions, "findings:read") {
		t.Errorf("after a scope was taken away: %+v %v", got, err)
	}
	b.h.policies[b.h.tenant] = tenantdom.MCPSettings{Disabled: true}
	refused("an organization that switched applications off", b.tenant, b.alice, grant)
	strict := b.h.withTrustedHosts(nil)
	b.h.policies[b.h.tenant] = tenantdom.MCPSettings{AnyClient: true}
	if _, err := strict.PrincipalOfConnection(ctx, b.tenant, b.alice, grant); err != nil {
		t.Errorf("an unverified application where all are allowed: %v", err)
	}
	b.h.policies[b.h.tenant] = tenantdom.MCPSettings{}
	if _, err := strict.PrincipalOfConnection(ctx, b.tenant, b.alice, grant); !errors.Is(err, mcpoauth.ErrInvalidToken) {
		t.Errorf("an application the organization no longer allows: %v", err)
	}
	// A connection that a new password ended can still be removed.
	b.h.exec(`UPDATE users SET credentials_changed_at = clock_timestamp() WHERE id = $1`, b.alice.String())
	if err := b.svc.RevokeConnection(ctx, b.tenant, grant, b.alice, false, mcpoauth.Actor{}); err != nil {
		t.Errorf("remove it after a new password: %v", err)
	}
	refused("removed", b.tenant, b.alice, grant)
}

// At most MaxWaiting changes of a connection wait, also when they are asked for at
// the same moment. One that was answered makes room.
func TestConfirmation_OnlySoManyWait_DB(t *testing.T) {
	b, ctx := newPressBench(t), t.Context()
	first := b.ask(mcpoauth.OriginOf(b.p), comment("x", nil))
	one := func() error {
		_, err := b.svc.RequestConfirmation(ctx, mcpoauth.OriginOf(b.p), comment("x", nil), mcpoauth.Actor{})
		return err
	}
	errs := make([]error, mcpoauthdom.MaxWaiting+10)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = one() })
	}
	wg.Wait()
	refused := 0
	for _, err := range errs {
		if errors.Is(err, mcpoauthdom.ErrTooManyWaiting) {
			refused++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if refused != 11 {
		t.Errorf("%d of %d refused, want 11", refused, len(errs))
	}
	if err := one(); !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "answer the waiting ones first") {
		t.Errorf("the application is told %v", err)
	}
	if err := b.svc.DenyConfirmation(ctx, b.tenant, b.alice, first.ID, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if err := one(); err != nil {
		t.Errorf("after one was answered: %v", err)
	}
	b.h.exec(`UPDATE mcp_action_confirmations SET expires_at = now() - interval '1 minute' WHERE grant_id = $1`, b.p.GrantID)
	if err := one(); err != nil {
		t.Errorf("after the others expired: %v", err)
	}
}
