package mcpoauth_test

// A confirmation has two times: how long it waits for the person's press,
// and how long the application then has to use it. The second starts at the
// press.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestConfirmation_LastsFromThePress(t *testing.T) {
	const tool = "add_finding_comment"
	ctx := context.Background()
	at := func(m, s int) time.Duration { return time.Duration(m)*time.Minute + time.Duration(s)*time.Second }

	h := newHarness(t)
	svc := h.withConfirmations()
	alice := h.member(h.tenant, "owner")
	tenant := shared.MustIDFromString(h.tenant)
	tok := h.connect(alice, h.tenant)
	p, err := h.principal(tok.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now().UTC().Truncate(time.Second)
	now := start
	mcpoauth.SetClock(svc, func() time.Time { return now })
	ask := func(t *testing.T) string {
		t.Helper()
		now = start
		c, err := svc.RequestConfirmation(ctx, p, tool, "digest", "Add a comment", mcpoauth.Actor{})
		if err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	decide := func(id string, after time.Duration, yes bool) error {
		now = start.Add(after)
		return svc.DecideConfirmation(ctx, tenant, alice, shared.MustIDFromString(id), yes, mcpoauth.Actor{})
	}
	use := func(id string, after time.Duration) error {
		now = start.Add(after)
		return svc.UseConfirmation(ctx, p, id, tool, "digest")
	}
	refused := func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, mcpoauthdom.ErrConfirmationRequired) {
			t.Fatalf("got %v, want the confirmation refused", err)
		}
	}

	t.Run("pressed late, used after the request would have ended", func(t *testing.T) {
		id := ask(t)
		if err := decide(id, at(4, 50), true); err != nil {
			t.Fatal(err)
		}
		if err := use(id, at(6, 0)); err != nil {
			t.Fatalf("use 70s after the press: %v", err)
		}
		refused(t, use(id, at(6, 1)))
	})
	t.Run("five minutes after the press it has ended", func(t *testing.T) {
		id := ask(t)
		if err := decide(id, at(4, 50), true); err != nil {
			t.Fatal(err)
		}
		refused(t, use(id, at(9, 51)))
	})
	t.Run("the request waits fifteen minutes", func(t *testing.T) {
		id := ask(t)
		if err := decide(id, at(14, 59), true); err != nil {
			t.Fatalf("press at 14:59: %v", err)
		}
		if err := use(id, at(19, 58)); err != nil {
			t.Fatalf("use 4:59 after the press: %v", err)
		}
	})
	t.Run("no press after fifteen minutes", func(t *testing.T) {
		id := ask(t)
		if err := decide(id, at(15, 1), true); !errors.Is(err, mcpoauthdom.ErrNotFound) {
			t.Fatalf("press at 15:01: %v, want not found", err)
		}
		refused(t, use(id, at(15, 2)))
	})
	t.Run("a denied one is never usable and keeps its end", func(t *testing.T) {
		id := ask(t)
		if err := decide(id, at(1, 0), false); err != nil {
			t.Fatal(err)
		}
		if err := decide(id, at(2, 0), true); err == nil {
			t.Fatal("a denied confirmation was approved")
		}
		refused(t, use(id, at(2, 1)))
		var end time.Time
		if err := h.db.QueryRowContext(ctx, `SELECT expires_at FROM mcp_action_confirmations WHERE tenant_id = $1 AND id = $2`,
			h.tenant, id).Scan(&end); err != nil {
			t.Fatal(err)
		}
		if !end.Equal(start.Add(15 * time.Minute)) {
			t.Errorf("end of a denied one is %s after the request, want 15m", end.Sub(start))
		}
	})
	t.Run("a second press does not extend", func(t *testing.T) {
		id := ask(t)
		if err := decide(id, at(1, 0), true); err != nil {
			t.Fatal(err)
		}
		if err := decide(id, at(5, 0), true); err == nil {
			t.Fatal("pressed twice")
		}
		refused(t, use(id, at(6, 1)))
	})
	t.Run("a connection revoked right after the press is refused", func(t *testing.T) {
		id := ask(t)
		if err := decide(id, at(1, 0), true); err != nil {
			t.Fatal(err)
		}
		if err := h.svc.RevokeConnection(ctx, tenant, shared.MustIDFromString(p.GrantID), alice, false, mcpoauth.Actor{}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.principal(tok.AccessToken); err == nil {
			t.Fatal("the revoked connection still signs in")
		}
	})
}
