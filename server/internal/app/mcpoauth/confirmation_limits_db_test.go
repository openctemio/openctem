package mcpoauth_test

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// asker asks for confirmations over one connection.
type asker struct {
	h   *harness
	svc *mcpoauth.Service
	p   *mcpoauth.Principal
}

func (h *harness) asker(user shared.ID, tenant string) asker {
	h.t.Helper()
	p, err := h.principal(h.connect(user, tenant).AccessToken)
	if err != nil {
		h.t.Fatal(err)
	}
	return asker{h, h.withConfirmations(), p}
}

func (a asker) ask(what string) (*mcpoauth.PendingConfirmation, error) {
	return a.svc.RequestConfirmation(a.h.t.Context(), a.p, "add_finding_comment",
		mcpoauth.ArgsDigest("add_finding_comment", map[string]any{"content": what}), what, mcpoauth.Actor{})
}

func (a asker) must(n int) (last *mcpoauth.PendingConfirmation) {
	a.h.t.Helper()
	for i := range n {
		c, err := a.ask(fmt.Sprintf("note %d", i))
		if err != nil {
			a.h.t.Fatalf("confirmation %d of %d: %v", i+1, n, err)
		}
		last = c
	}
	return last
}

// refused returns when the application may ask again.
func (a asker) refused() time.Time {
	a.h.t.Helper()
	before := a.stored()
	_, err := a.ask("one more")
	var le *mcpoauthdom.ConfirmationLimitError
	if !errors.As(err, &le) {
		a.h.t.Fatalf("one more: %v, want a limit", err)
	}
	if n := a.stored(); n != before {
		a.h.t.Errorf("%d confirmations stored, want still %d", n, before)
	}
	return le.RetryAt
}

func (a asker) stored() (n int) {
	a.h.t.Helper()
	if err := a.h.db.QueryRowContext(a.h.t.Context(), `SELECT count(*) FROM mcp_action_confirmations WHERE tenant_id = $1 AND user_id = $2`,
		a.p.TenantID, a.p.UserID).Scan(&n); err != nil {
		a.h.t.Fatal(err)
	}
	return n
}

func within(t *testing.T, at time.Time, want time.Duration) {
	t.Helper()
	if d := time.Until(at); d <= want-time.Minute || d > want+time.Second {
		t.Errorf("wait %s, want about %s", d, want)
	}
}

func TestConfirmations_WaitingLimit(t *testing.T) {
	h := newHarness(t)
	alice, bob := h.member(h.tenant, "owner"), h.member(h.tenant, "owner")
	h.join(h.other, alice.String(), "owner")
	a := h.asker(alice, h.tenant)
	last := a.must(mcpoauthdom.MaxWaitingConfirmations)
	within(t, a.refused(), mcpoauthdom.ConfirmationTTL)

	// Another person, and the same person in another organization, have their own.
	h.asker(bob, h.tenant).must(1)
	h.asker(alice, h.other).must(1)

	// Connecting again does not start a new count.
	a = h.asker(alice, h.tenant)
	a.refused()

	// One answered, and one expired, no longer wait.
	if err := a.svc.DecideConfirmation(t.Context(), shared.MustIDFromString(h.tenant), alice, shared.MustIDFromString(last.ID), false, mcpoauth.Actor{}); err != nil {
		t.Fatal(err)
	}
	last = a.must(1)
	a.refused()
	h.exec(`UPDATE mcp_action_confirmations SET expires_at = now() - interval '1 second' WHERE id = $1`, last.ID)
	a.must(1)
	a.refused()
}

func TestConfirmations_HourLimit(t *testing.T) {
	h := newHarness(t)
	a := h.asker(h.member(h.tenant, "owner"), h.tenant)
	for range mcpoauthdom.MaxConfirmationsPerHour {
		a.must(1)
		h.exec(`UPDATE mcp_action_confirmations SET status = 'used' WHERE tenant_id = $1`, h.tenant)
	}
	within(t, a.refused(), time.Hour)

	h.exec(`UPDATE mcp_action_confirmations SET created_at = created_at - interval '61 minutes'
		WHERE id = (SELECT id FROM mcp_action_confirmations WHERE tenant_id = $1 ORDER BY created_at LIMIT 1)`, h.tenant)
	a.must(1)
	a.refused()
}

func TestConfirmations_LimitHoldsWhenCallsCross(t *testing.T) {
	h := newHarness(t)
	a := h.asker(h.member(h.tenant, "owner"), h.tenant)
	var wg sync.WaitGroup
	for i := range 4 * mcpoauthdom.MaxWaitingConfirmations {
		wg.Go(func() { _, _ = a.ask(fmt.Sprintf("crossing %d", i)) })
	}
	wg.Wait()
	if n := a.stored(); n != mcpoauthdom.MaxWaitingConfirmations {
		t.Errorf("%d confirmations stored, want %d", n, mcpoauthdom.MaxWaitingConfirmations)
	}
}
