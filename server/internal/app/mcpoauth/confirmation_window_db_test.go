package mcpoauth_test

// A confirmation waits fifteen minutes for the press. The press is the last
// step, so nothing can run out after it.

import (
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestConfirmation_WaitsFifteenMinutes_DB(t *testing.T) {
	at := func(m, s int) time.Duration { return time.Duration(m)*time.Minute + time.Duration(s)*time.Second }
	b := newPressBench(t)
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	mcpoauth.SetClock(b.svc, func() time.Time { return now })
	ask := func() *mcpoauth.ConfirmationView {
		now = start
		return b.ask(mcpoauth.OriginOf(b.p), comment("x", nil))
	}
	press := func(v *mcpoauth.ConfirmationView, after time.Duration) error {
		now = start.Add(after)
		return b.claim(v)
	}
	deny := func(v *mcpoauth.ConfirmationView, after time.Duration) error {
		now = start.Add(after)
		return b.svc.DenyConfirmation(t.Context(), b.tenant, b.alice, v.ID, mcpoauth.Actor{})
	}
	end := func(v *mcpoauth.ConfirmationView) time.Duration {
		var end time.Time
		if err := b.h.db.QueryRowContext(t.Context(), `SELECT expires_at FROM mcp_action_confirmations WHERE tenant_id = $1 AND id = $2`,
			b.tenant.String(), v.ID.String()).Scan(&end); err != nil {
			t.Fatal(err)
		}
		return end.Sub(start)
	}

	late := ask()
	if err := press(late, at(14, 59)); err != nil {
		t.Errorf("press at 14:59: %v", err)
	}
	b.wantNone("a second press", press(late, at(14, 59)))
	if got := end(late); got != at(15, 0) {
		t.Errorf("the press moved the end to %s", got)
	}
	// Long after the press its result is stored and read as any other.
	now = start.Add(at(19, 0))
	if err := b.svc.SaveConfirmationResult(t.Context(), b.tenant, late.ID, []byte(`{"outcome":"done"}`)); err != nil {
		t.Errorf("the result four minutes after the press: %v", err)
	}
	if v, err := b.svc.ConfirmationStatus(t.Context(), b.p, late.ID.String()); err != nil || len(v.Result) == 0 || !v.DecidedAt.Equal(start.Add(at(14, 59))) {
		t.Errorf("read by its application: %+v, %v", v, err)
	}

	gone := ask()
	b.wantNone("press at 15:01", press(gone, at(15, 1)))
	b.wantNone("refusal at 15:01", deny(gone, at(15, 1)))

	refused := ask()
	if err := deny(refused, at(1, 0)); err != nil {
		t.Fatal(err)
	}
	b.wantNone("a press after the refusal", press(refused, at(2, 0)))
	if got := end(refused); got != at(15, 0) {
		t.Errorf("a refused one ends after %s", got)
	}

	revoked := ask()
	if err := b.svc.RevokeConnection(t.Context(), b.tenant, shared.MustIDFromString(b.p.GrantID), b.alice, false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.svc.PrincipalOfConnection(t.Context(), b.tenant, b.alice, revoked.GrantID); !errors.Is(err, mcpoauth.ErrInvalidToken) {
		t.Errorf("a removed connection still acts at the press: %v", err)
	}
	if mcpoauthdom.ConfirmationTTL != at(15, 0) {
		t.Errorf("a request waits %s", mcpoauthdom.ConfirmationTTL)
	}
}
