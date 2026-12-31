package mcpoauth_test

// Whether an application asks before each change is decided by the person
// who connected it (docs/specs/ai-acts.md, R11a and R11b).
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"errors"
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
	// Any live connection that asks counts, not only the last one.
	set(again, false)
	third, _ := connect()
	if !kept(third) {
		t.Error("a live connection asks, and the new one does not")
	}
	set(grant, false)
	set(third, false)
	if fourth, token4 := connect(); kept(fourth) || !atOnce(token4) {
		t.Error("no connection asks, and the new one was set to")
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
	if !asks(mcpoauth.Choice{AskBeforeChanges: true}) {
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
