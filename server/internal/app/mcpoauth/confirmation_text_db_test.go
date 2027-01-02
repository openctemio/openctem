package mcpoauth_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// confirmer is a member with a connection and the service that keeps
// confirmations.
func confirmer(t *testing.T) (*harness, *mcpoauth.Service, *mcpoauth.Principal, shared.ID) {
	t.Helper()
	h := newHarness(t)
	svc := h.withConfirmations()
	alice := h.member(h.tenant, "owner")
	tok, oerr := h.exchange(h.approve(alice, h.tenant, authorizeQuery(nil)), verifier, nil)
	if oerr != nil {
		t.Fatal(oerr)
	}
	p, err := h.principal(tok.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	return h, svc, p, alice
}

// The page shows the whole action: a comment of the longest allowed length, in
// any script, keeps its last line and its separate fields.
func TestConfirmationShowsTheWholeAction(t *testing.T) {
	ctx := context.Background()
	const last = "Visible to the campaign's client: yes"
	title := strings.Repeat("\U0001F600", safetext.MaxTitleRunes)
	for name, ch := range map[string]string{
		"plain": "a", "three-byte letters": "\u6f22", "emoji": "\U0001F600", "angle brackets": "<",
		"quotes": `"`, "line breaks": "\n", "line separators": "\u2028",
	} {
		t.Run(name, func(t *testing.T) {
			h, svc, p, alice := confirmer(t) // each its own person: few may wait at a time
			content := strings.Repeat(ch, 4000)
			msg := &mcpoauth.SummaryMessage{Code: "mcp.add_finding_comment", Params: map[string]any{
				"finding": title, "severity": "high", "content": content, "client_visible": true}}
			pend, err := svc.RequestConfirmation(ctx, mcpoauth.OriginOf(p), comment(title+":\n\n"+content+"\n\n"+last, msg), mcpoauth.Actor{})
			if err != nil {
				t.Fatalf("an allowed comment is refused: %v", err)
			}
			v, err := svc.GetConfirmation(ctx, shared.MustIDFromString(h.tenant), alice, shared.MustIDFromString(pend.ID))
			if err != nil {
				t.Fatal(err)
			}
			if v.SummaryCode == "" || v.SummaryParams["content"] != content || v.SummaryParams["client_visible"] != true {
				t.Error("the separate fields (text, client visibility) are not all there")
			}
			if !strings.HasSuffix(v.Summary, last) {
				t.Error("the text shown ends before the client visibility line")
			}
		})
	}
}

// What cannot be shown whole is refused, never cut, and nothing is stored.
func TestConfirmationThatDoesNotFitIsRefused(t *testing.T) {
	h, svc, p, _ := confirmer(t)
	const code = "mcp.add_finding_comment"
	for name, c := range map[string]struct {
		summary string
		msg     *mcpoauth.SummaryMessage
	}{
		"text too long":     {strings.Repeat("a", 12001), nil},
		"fields too long":   {"x", &mcpoauth.SummaryMessage{Code: code, Params: map[string]any{"content": strings.Repeat("a", 40000)}}},
		"code not a code":   {"x", &mcpoauth.SummaryMessage{Code: "Not A Code", Params: map[string]any{"content": "x"}}},
		"value not a value": {"x", &mcpoauth.SummaryMessage{Code: code, Params: map[string]any{"content": func() {}}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.RequestConfirmation(context.Background(), mcpoauth.OriginOf(p), comment(c.summary, c.msg), mcpoauth.Actor{})
			if !errors.Is(err, shared.ErrValidation) {
				t.Errorf("err = %v, want a validation error", err)
			}
		})
	}
	var n int
	if err := h.db.QueryRowContext(t.Context(), `SELECT count(*) FROM mcp_action_confirmations WHERE tenant_id = $1`, h.tenant).Scan(&n); err != nil || n != 0 {
		t.Errorf("stored confirmations = %d (%v), want 0", n, err)
	}
}
