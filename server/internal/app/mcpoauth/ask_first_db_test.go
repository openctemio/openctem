package mcpoauth_test

// Whether an application asks before each change is decided by the person
// who connected it (docs/specs/ai-acts.md, R11a and R11b).
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"errors"
	"net/url"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestAskFirstIsForThePersonOfTheConnection(t *testing.T) {
	e := newFullDataEnv(t)
	ctx := context.Background()
	tenant := shared.MustIDFromString(e.tenant)
	owner := e.member(e.tenant, "owner")
	other := e.member(e.tenant, "owner")
	connect := func() (shared.ID, string) {
		t.Helper()
		code := e.approve(owner, e.tenant, authorizeQuery(nil))
		tok, oerr := e.exchange(code, verifier, nil)
		if oerr != nil {
			t.Fatal(oerr)
		}
		p, err := e.principal(tok.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		return shared.MustIDFromString(p.GrantID), tok.AccessToken
	}
	atOnce := func(token string) bool {
		t.Helper()
		p, err := e.principal(token)
		if err != nil {
			t.Fatal(err)
		}
		return p.RunsAtOnce
	}

	kept := func(grant shared.ID) bool {
		t.Helper()
		var on bool
		if err := e.db.QueryRowContext(ctx, `SELECT COALESCE(ask_first, false) FROM mcp_oauth_grants WHERE id = $1`, grant.String()).Scan(&on); err != nil {
			t.Fatal(err)
		}
		return on
	}
	set := func(grant shared.ID, ask bool) {
		t.Helper()
		if err := e.svc.SetAskFirst(ctx, tenant, grant, owner, ask, mcpoauth.Actor{}); err != nil {
			t.Fatal(err)
		}
	}

	grant, token := connect()
	if !atOnce(token) {
		t.Fatal("a connection nobody switched asking on for asks")
	}
	if err := e.svc.SetAskFirst(ctx, tenant, grant, other, true, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Errorf("another person: %v", err)
	}
	if err := e.svc.SetAskFirst(ctx, shared.MustIDFromString(e.other), grant, owner, true, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Errorf("another organization: %v", err)
	}
	if !atOnce(token) || e.audit.find(auditdom.ActionMCPAskFirstChanged) != nil {
		t.Fatal("a refused change changed something")
	}
	set(grant, true)
	if atOnce(token) {
		t.Fatal("switched on, it does not ask")
	}
	if ev := e.audit.find(auditdom.ActionMCPAskFirstChanged); ev == nil || ev.Metadata["ask_first"] != true {
		t.Errorf("audit: %+v", ev)
	}

	// Connected again: asking is kept.
	again, token2 := connect()
	if atOnce(token2) || !kept(again) {
		t.Error("the choice to be asked was lost")
	}
	// Switched off on the last connection: an older one that still asks does
	// not bring the question back.
	set(again, false)
	third, token3 := connect()
	if kept(third) || !atOnce(token3) {
		t.Error("an older connection asks, and the new one follows it instead of the last one")
	}

	// An ended connection cannot be changed.
	if err := e.svc.RevokeConnection(ctx, tenant, third, owner, false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAskFirst(ctx, tenant, third, owner, false, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Errorf("an ended connection: %v", err)
	}
}

// "Ask me before each change" on the consent page: the connection asks from
// its first request, the page says so for the next one, and it is audited.
func TestAskingChosenAtConsent(t *testing.T) {
	e := newFullDataEnv(t)
	owner := e.member(e.tenant, "owner")
	asks := func(choice mcpoauth.Choice) bool {
		t.Helper()
		token, err := e.choose(owner, choice)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.principal(token)
		if err != nil {
			t.Fatal(err)
		}
		return !p.RunsAtOnce
	}
	if asks(mcpoauth.Choice{}) {
		t.Fatal("not ticked, and it asks")
	}
	if !asks(mcpoauth.Choice{AskBeforeChanges: ptr(true)}) {
		t.Fatal("ticked, and it does not ask")
	}
	var audited []any
	for _, ev := range e.audit.events {
		if ev.Action == auditdom.ActionMCPClientAuthorized {
			audited = append(audited, ev.Metadata["ask_first"])
		}
	}
	if len(audited) != 2 || audited[0] != false || audited[1] != true {
		t.Fatalf("the consent audit says ask_first %v", audited)
	}
	if !asks(mcpoauth.Choice{}) {
		t.Error("connected again without the tick, the choice to be asked was lost")
	}
}

func ptr(b bool) *bool { return &b }

// askRig connects one application again and again and reads what each
// connection was stored with.
type askRig struct{ *fullDataEnv }

func (r askRig) connect(user shared.ID, tenant string, choice mcpoauth.Choice) shared.ID {
	r.t.Helper()
	to, err := r.svc.ApproveChoice(context.Background(), mustStart(r.t, r.harness), user, shared.MustIDFromString(tenant), choice, mcpoauth.Actor{})
	if err != nil {
		r.t.Fatal(err)
	}
	u, err := url.Parse(to)
	if err != nil {
		r.t.Fatal(err)
	}
	tok, oerr := r.exchange(u.Query().Get("code"), verifier, nil)
	if oerr != nil {
		r.t.Fatal(oerr)
	}
	p, err := r.principal(tok.AccessToken)
	if err != nil {
		r.t.Fatal(err)
	}
	return shared.MustIDFromString(p.GrantID)
}

func (r askRig) asks(grant shared.ID) bool {
	r.t.Helper()
	var on bool
	if err := r.db.QueryRowContext(context.Background(), `SELECT COALESCE(ask_first, false) FROM mcp_oauth_grants WHERE id = $1`, grant.String()).Scan(&on); err != nil {
		r.t.Fatal(err)
	}
	return on
}

func (r askRig) set(user, grant shared.ID, ask bool) {
	r.t.Helper()
	if err := r.svc.SetAskFirst(context.Background(), shared.MustIDFromString(r.tenant), grant, user, ask, mcpoauth.Actor{}); err != nil {
		r.t.Fatal(err)
	}
}

// R11b: a new connection that says nothing asks when the last one of the same
// person, application and organization does, whatever older ones do.
func TestAskFirstFollowsTheLastConnection(t *testing.T) {
	e := askRig{newFullDataEnv(t)}
	owner := e.member(e.tenant, "owner")
	first := e.connect(owner, e.tenant, mcpoauth.Choice{AskBeforeChanges: ptr(true)})
	second := e.connect(owner, e.tenant, mcpoauth.Choice{})
	if !e.asks(second) {
		t.Fatal("the last connection asks, and the new one does not")
	}
	e.set(owner, second, false)
	third := e.connect(owner, e.tenant, mcpoauth.Choice{})
	if e.asks(third) {
		t.Error("an older connection asks, and the new one follows it instead of the last one")
	}
	if !e.asks(first) {
		t.Error("the older connection was changed")
	}

	// The last one counts after it was ended, too; an older live one does not.
	e.set(owner, third, true)
	if err := e.svc.RevokeConnection(context.Background(), shared.MustIDFromString(e.tenant), third, owner, false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	fourth := e.connect(owner, e.tenant, mcpoauth.Choice{})
	if !e.asks(fourth) {
		t.Error("the last connection was ended while asking, and the choice was lost")
	}
	e.set(owner, fourth, false)
	if err := e.svc.RevokeConnection(context.Background(), shared.MustIDFromString(e.tenant), fourth, owner, false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if e.asks(e.connect(owner, e.tenant, mcpoauth.Choice{})) {
		t.Error("the last connection, ended, did not ask, and an older live one decided")
	}
}

// The consent page may clear the box. The older connection keeps its choice,
// and the audit entry says what it was and what it became.
func TestTheConsentPageMayStopAsking(t *testing.T) {
	e := askRig{newFullDataEnv(t)}
	owner := e.member(e.tenant, "owner")
	first := e.connect(owner, e.tenant, mcpoauth.Choice{AskBeforeChanges: ptr(true)})
	second := e.connect(owner, e.tenant, mcpoauth.Choice{AskBeforeChanges: ptr(false)})
	if e.asks(second) {
		t.Error("the page cleared the box, and the new connection asks")
	}
	if !e.asks(first) {
		t.Error("the older connection was changed")
	}
	var last map[string]any
	for _, ev := range e.audit.events {
		if ev.Action == auditdom.ActionMCPClientAuthorized {
			last = ev.Metadata
		}
	}
	if last["ask_first"] != false || last["ask_first_before"] != true {
		t.Errorf("audit: ask_first %v, ask_first_before %v", last["ask_first"], last["ask_first_before"])
	}
}

func TestAskFirstIsKeptWhenThePageSaysNothing(t *testing.T) {
	e := askRig{newFullDataEnv(t)}
	owner := e.member(e.tenant, "owner")
	e.connect(owner, e.tenant, mcpoauth.Choice{AskBeforeChanges: ptr(true)})
	if !e.asks(e.connect(owner, e.tenant, mcpoauth.Choice{})) {
		t.Fatal("nothing said, and the choice to be asked was lost")
	}
	var last map[string]any
	for _, ev := range e.audit.events {
		if ev.Action == auditdom.ActionMCPClientAuthorized {
			last = ev.Metadata
		}
	}
	if last["ask_first"] != true || last["ask_first_before"] != true {
		t.Errorf("audit: ask_first %v, ask_first_before %v", last["ask_first"], last["ask_first_before"])
	}
}

// Another person's and another organization's connection of the same
// application has no say, although each is newer than the person's own.
func TestAskFirstIgnoresOtherPeopleAndOrganizations(t *testing.T) {
	e := askRig{newFullDataEnv(t)}
	owner := e.member(e.tenant, "owner")
	other := e.member(e.tenant, "owner")
	e.join(e.other, owner.String(), "owner")
	for _, mine := range []bool{false, true} {
		e.connect(owner, e.tenant, mcpoauth.Choice{AskBeforeChanges: ptr(mine)})
		e.connect(other, e.tenant, mcpoauth.Choice{AskBeforeChanges: ptr(!mine)})
		e.connect(owner, e.other, mcpoauth.Choice{AskBeforeChanges: ptr(!mine)})
		if got := e.asks(e.connect(owner, e.tenant, mcpoauth.Choice{})); got != mine {
			t.Errorf("own last connection asks=%v, the new one asks=%v", mine, got)
		}
	}
}

// unreadableAsking is the store when the last choice cannot be read.
type unreadableAsking struct{ mcpoauthdom.Repository }

func (unreadableAsking) AsksFirstAlready(context.Context, shared.ID, shared.ID, string) (bool, error) {
	return false, errors.New("the database is away")
}

// An unreadable last choice refuses the approval: asking is never switched
// off by a fault, whatever the page said.
func TestAnUnreadableLastChoiceRefusesTheApproval(t *testing.T) {
	e := askRig{newFullDataEnv(t)}
	owner := e.member(e.tenant, "owner")
	cfg := e.cfg
	cfg.Repository = unreadableAsking{cfg.Repository}
	cfg.FullData, cfg.Audit = e.roles, e.audit
	broken, err := mcpoauth.NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	broken.SetStepUpGate(e.gate)
	for name, choice := range map[string]mcpoauth.Choice{"nothing said": {}, "cleared": {AskBeforeChanges: ptr(false)}} {
		id := mustStart(t, e.harness)
		to, err := broken.ApproveChoice(context.Background(), id, owner, shared.MustIDFromString(e.tenant), choice, mcpoauth.Actor{})
		if err == nil || to != "" {
			t.Errorf("%s: approved with the last choice unread: %q %v", name, to, err)
		}
		var status string
		if err := e.db.QueryRowContext(context.Background(), `SELECT status FROM mcp_oauth_requests WHERE id = $1`, id.String()).Scan(&status); err != nil || status != "pending" {
			t.Errorf("%s: request %q %v, want pending", name, status, err)
		}
	}
}
