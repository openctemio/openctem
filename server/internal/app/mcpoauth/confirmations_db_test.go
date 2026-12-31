package mcpoauth_test

// What a confirmation shows, over a migrated database.

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (h *harness) withConfirmations() *mcpoauth.Service {
	h.t.Helper()
	cfg := h.cfg
	cfg.Confirmations = cfg.Clients.(interface {
		mcpoauthdom.ClientRepository
		mcpoauthdom.ConfirmationRepository
	})
	svc, err := mcpoauth.NewService(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	return svc
}

// What the person approves is what is stored: hidden characters in the
// summary and in the client name never reach the confirmation page.
func TestConfirmationSummaryIsCleaned(t *testing.T) {
	h := newHarness(t)
	svc := h.withConfirmations()
	ctx := context.Background()
	alice := h.member(h.tenant, "owner")
	tok, oerr := h.exchange(h.approve(alice, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	p, err := h.principal(tok.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	dirty := "Add a comment: \u202eevil\u200b text\U000E0041\x00 done"
	pending, err := svc.RequestConfirmation(ctx, mcpoauth.OriginOf(p), comment(dirty, nil), mcpoauth.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	view, err := svc.GetConfirmation(ctx, shared.MustIDFromString(h.tenant), alice, shared.MustIDFromString(pending.ID))
	if err != nil {
		t.Fatal(err)
	}
	if view.Summary != "Add a comment: evil text done" {
		t.Fatalf("summary not cleaned: %q", view.Summary)
	}
}

// The summary message is stored and read back with the confirmation, only
// for its own user.
func TestConfirmationSummaryMessage(t *testing.T) {
	h := newHarness(t)
	svc := h.withConfirmations()
	ctx := context.Background()
	alice := h.member(h.tenant, "owner")
	bob := h.member(h.tenant, "owner")
	tok, oerr := h.exchange(h.approve(alice, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	p, err := h.principal(tok.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	tenant := shared.MustIDFromString(h.tenant)
	msg := &mcpoauth.SummaryMessage{Code: "mcp.add_finding_comment", Params: map[string]any{
		"finding": "SQL injection", "severity": "high", "content": "note", "client_visible": false,
	}}
	pending, err := svc.RequestConfirmation(ctx, mcpoauth.OriginOf(p), comment("Add a comment", msg), mcpoauth.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	v, err := svc.GetConfirmation(ctx, tenant, alice, shared.MustIDFromString(pending.ID))
	if err != nil {
		t.Fatal(err)
	}
	if v.SummaryCode != "mcp.add_finding_comment" || v.SummaryParams["content"] != "note" ||
		v.SummaryParams["client_visible"] != false || v.Summary != "Add a comment" {
		t.Fatalf("view %+v", v)
	}
	if _, err := svc.GetConfirmation(ctx, tenant, bob, shared.MustIDFromString(pending.ID)); !errors.Is(err, mcpoauthdom.ErrNotFound) {
		t.Fatalf("other user read the confirmation: %v", err)
	}
}
