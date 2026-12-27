package mcpoauth_test

// Whether an application asks before each comment is decided by the person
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
		code, _ := e.approveFull(owner, e.tenant)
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

	grant, token := connect()
	// The connection of this test was not allowed "Work for you".
	if atOnce(token) {
		t.Fatal("a connection that was not allowed to work at once does")
	}
	if err := e.svc.SetAskFirst(ctx, tenant, grant, other, false, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Errorf("another person: %v", err)
	}
	if err := e.svc.SetAskFirst(ctx, shared.MustIDFromString(e.other), grant, owner, false, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Errorf("another organization: %v", err)
	}
	if atOnce(token) || e.audit.find(auditdom.ActionMCPAskFirstChanged) != nil {
		t.Fatal("a refused change changed something")
	}
	if err := e.svc.SetAskFirst(ctx, tenant, grant, owner, false, mcpoauth.Actor{}); err != nil || !atOnce(token) {
		t.Fatalf("switched off: %v", err)
	}
	if ev := e.audit.find(auditdom.ActionMCPAskFirstChanged); ev == nil || ev.Metadata["ask_first"] != false {
		t.Errorf("audit: %+v", ev)
	}

	// Connected again: not asking is not kept, asking is.
	again, token2 := connect()
	if atOnce(token2) {
		t.Error("the new connection kept the permission not to ask")
	}
	if err := e.svc.SetAskFirst(ctx, tenant, again, owner, true, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	third, _ := connect()
	var kept bool
	if err := e.db.QueryRowContext(ctx, `SELECT COALESCE(ask_first, false) FROM mcp_oauth_grants WHERE id = $1`, third.String()).Scan(&kept); err != nil || !kept {
		t.Errorf("the choice to be asked was lost: %v", err)
	}

	// An ended connection cannot be changed.
	if err := e.svc.RevokeConnection(ctx, tenant, third, owner, false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAskFirst(ctx, tenant, third, owner, false, mcpoauth.Actor{}); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Errorf("an ended connection: %v", err)
	}
}
