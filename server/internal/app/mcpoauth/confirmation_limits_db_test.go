package mcpoauth_test

import (
	"encoding/json"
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
	return a.svc.RequestConfirmation(a.h.t.Context(), mcpoauth.OriginOf(a.p), proposal("add_finding_comment", what, what, nil), mcpoauth.Actor{})
}

// proposal is a change with one argument, shown as text and msg.
func proposal(tool, what, text string, msg *mcpoauth.SummaryMessage) mcpoauth.Proposal {
	args := map[string]any{"content": what}
	raw, _ := json.Marshal(args)
	return mcpoauth.Proposal{Tool: tool, Args: raw, ArgsDigest: mcpoauth.ArgsDigest(tool, args), Summary: text, Message: msg}
}

func (a asker) must(n int) (last *mcpoauth.PendingConfirmation) {
	a.h.t.Helper()
	for i := range n {
		c, err := a.ask("note " + shared.NewID().String())
		if err != nil {
			a.h.t.Fatalf("confirmation %d of %d: %v", i+1, n, err)
		}
		last = c
	}
	return last
}

// refused returns the limit one more action meets.
func (a asker) refused() mcpoauthdom.ConfirmationLimitError {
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
	return *le
}

func (a asker) stored() (n int) {
	a.h.t.Helper()
	if err := a.h.db.QueryRowContext(a.h.t.Context(), `SELECT count(*) FROM mcp_action_confirmations WHERE tenant_id = $1 AND user_id = $2`,
		a.p.TenantID, a.p.UserID).Scan(&n); err != nil {
		a.h.t.Fatal(err)
	}
	return n
}

// One question about many findings is one change that waits.
func TestConfirmationLimits_AListIsOneChange(t *testing.T) {
	h := newHarness(t)
	a := h.asker(h.member(h.tenant, "owner"), h.tenant)
	for range mcpoauthdom.MaxWaitingConfirmations {
		ids := make([]string, 200)
		for i := range ids {
			ids[i] = shared.NewID().String()
		}
		args := map[string]any{"finding_ids": ids}
		raw, _ := json.Marshal(args)
		if _, err := a.svc.RequestConfirmation(t.Context(), mcpoauth.OriginOf(a.p), mcpoauth.Proposal{Tool: "report_fix", Args: raw,
			ArgsDigest: mcpoauth.ArgsDigest("report_fix", args), Summary: "200 findings are fixed"}, mcpoauth.Actor{}); err != nil {
			t.Fatal(err)
		}
	}
	if le := a.refused(); len(le.Waiting) != mcpoauthdom.MaxWaitingConfirmations || le.HourFull {
		t.Errorf("%+v", le)
	}
}

// oldest is the first that ends of those that wait.
func (a asker) oldest() *mcpoauth.PendingConfirmation {
	a.h.t.Helper()
	return &mcpoauth.PendingConfirmation{ID: a.refused().Waiting[0].ID.String()}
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
	first := a.must(1)
	h.exec(`UPDATE mcp_action_confirmations SET expires_at = expires_at - interval '5 minutes' WHERE id = $1`, first.ID)
	last := a.must(mcpoauthdom.MaxWaitingConfirmations - 1)
	le := a.refused()
	within(t, le.RetryAt, mcpoauthdom.ConfirmationTTL-5*time.Minute)
	if len(le.Waiting) != mcpoauthdom.MaxWaitingConfirmations || le.HourFull || le.Waiting[0].URL != first.URL || !le.Waiting[0].ExpiresAt.Equal(le.RetryAt) {
		t.Errorf("%+v, want all that wait, the first to end first", le)
	}

	// Another person, and the same person in another organization, have their own.
	h.asker(bob, h.tenant).must(1)
	elsewhere := h.asker(alice, h.other)
	elsewhere.must(mcpoauthdom.MaxWaitingConfirmations)
	for _, w := range elsewhere.refused().Waiting {
		for _, mine := range le.Waiting {
			if w.ID == mine.ID {
				t.Error("a refusal shows what waits in another organization")
			}
		}
	}

	// Connecting again does not start a new count.
	a = h.asker(alice, h.tenant)
	a.refused()

	// One answered, and one expired, no longer wait.
	a.decide(last, false)
	last = a.must(1)
	a.refused()
	h.exec(`UPDATE mcp_action_confirmations SET expires_at = now() - interval '1 second' WHERE id = $1`, last.ID)
	a.must(1)
	a.refused()
}

func (a asker) decide(c *mcpoauth.PendingConfirmation, approve bool) {
	a.h.t.Helper()
	ctx, o, id := a.h.t.Context(), mcpoauth.OriginOf(a.p), shared.MustIDFromString(c.ID)
	v, err := a.svc.GetConfirmation(ctx, o.TenantID, o.UserID, id)
	if err == nil && approve {
		err = a.svc.ClaimConfirmation(ctx, v, mcpoauth.Actor{})
	} else if err == nil {
		err = a.svc.DenyConfirmation(ctx, o.TenantID, o.UserID, id, mcpoauth.Actor{})
	}
	if err != nil {
		a.h.t.Fatal(err)
	}
}

// Only what the person did not approve counts for the hour: one who presses yes
// each time goes on working.
func TestConfirmations_HourLimit(t *testing.T) {
	for name, unanswered := range map[string]func(asker, *mcpoauth.PendingConfirmation){
		"denied": func(a asker, c *mcpoauth.PendingConfirmation) { a.decide(c, false) },
		"expired": func(a asker, c *mcpoauth.PendingConfirmation) {
			a.h.exec(`UPDATE mcp_action_confirmations SET expires_at = now() - interval '1 second' WHERE id = $1`, c.ID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			a := h.asker(h.member(h.tenant, "owner"), h.tenant)
			for range mcpoauthdom.MaxConfirmationsPerHour + 5 {
				a.decide(a.must(1), true)
			}
			var first *mcpoauth.PendingConfirmation
			for range mcpoauthdom.MaxConfirmationsPerHour {
				c := a.must(1)
				unanswered(a, c)
				if first == nil {
					first = c
				}
			}
			le := a.refused()
			within(t, le.RetryAt, time.Hour)
			if !le.HourFull || len(le.Waiting) != 0 {
				t.Errorf("%+v, want the limit of the hour with none waiting", le)
			}

			h.exec(`UPDATE mcp_action_confirmations SET created_at = created_at - interval '61 minutes' WHERE id = $1`, first.ID)
			a.must(1)
			a.refused()
		})
	}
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

// Asking again for an action that waits gives the same request: no new place,
// no new entry in the log, and the time that is left.
func TestConfirmations_AskingAgainIsTheSameRequest(t *testing.T) {
	h := newHarness(t)
	alice := h.member(h.tenant, "owner")
	a := h.asker(alice, h.tenant)
	now := time.Now().UTC().Truncate(time.Second)
	mcpoauth.SetClock(a.svc, func() time.Time { return now })
	ask := func(a asker, tool, args, text string, msg *mcpoauth.SummaryMessage) *mcpoauth.PendingConfirmation {
		t.Helper()
		c, err := a.svc.RequestConfirmation(t.Context(), mcpoauth.OriginOf(a.p), proposal(tool, args, text, msg), mcpoauth.Actor{})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	says := func(severity string) *mcpoauth.SummaryMessage {
		return &mcpoauth.SummaryMessage{Code: "mcp.report_fix", Params: map[string]any{"severity": severity, "count": 2}}
	}
	first := ask(a, "report_fix", "one", "text", says("high"))
	if first.EndsIn != mcpoauthdom.ConfirmationTTL {
		t.Errorf("ends in %s", first.EndsIn)
	}
	now = now.Add(4 * time.Minute)
	if again := ask(a, "report_fix", "one", "text", says("high")); again.ID != first.ID || again.URL != first.URL || again.EndsIn != mcpoauthdom.ConfirmationTTL-4*time.Minute || a.stored() != 1 {
		t.Errorf("asked again: %+v, want %+v; %d stored", again, first, a.stored())
	}

	// Other arguments, another tool, or another connection, whose calls could
	// not use it: a request of its own.
	b := h.asker(alice, h.tenant)
	mcpoauth.SetClock(b.svc, func() time.Time { return now })
	for name, c := range map[string]*mcpoauth.PendingConfirmation{
		"arguments":  ask(a, "report_fix", "two", "text", says("high")),
		"tool":       ask(a, "other_tool", "one", "text", says("high")),
		"connection": ask(b, "report_fix", "one", "text", says("high")),
	} {
		if c.ID == first.ID {
			t.Errorf("another %s has the same request", name)
		}
	}

	// At the limit it is still found.
	a.must(mcpoauthdom.MaxWaitingConfirmations - 4)
	a.refused()
	if again := ask(a, "report_fix", "one", "text", says("high")); again.ID != first.ID {
		t.Error("at the limit, asking again is not the same request")
	}

	// What it says changed: the person is asked with the new text, and the
	// earlier request can no longer be confirmed. It takes no second place.
	changed := ask(a, "report_fix", "one", "text", says("critical"))
	if changed.ID == first.ID || changed.EndsIn != mcpoauthdom.ConfirmationTTL {
		t.Errorf("changed: %+v", changed)
	}
	v, err := a.svc.GetConfirmation(t.Context(), shared.MustIDFromString(h.tenant), alice, shared.MustIDFromString(first.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.svc.ClaimConfirmation(t.Context(), v, mcpoauth.Actor{}); err == nil || v.Waits() {
		t.Error("the earlier text was confirmed")
	}
	if le := a.refused(); len(le.Waiting) != mcpoauthdom.MaxWaitingConfirmations {
		t.Errorf("%d wait", len(le.Waiting))
	}

	// Records with other values are shown on the page too.
	a.decide(changed, false)
	records := proposal("report_fix", "one", "text", says("critical"))
	records.Items = json.RawMessage(`[{"id":"f1","before":"open"}]`)
	withItems, err := a.svc.RequestConfirmation(t.Context(), mcpoauth.OriginOf(a.p), records, mcpoauth.Actor{})
	if err != nil {
		t.Fatal(err)
	}
	records.Items = json.RawMessage(`[{"id":"f1","before":"in_progress"}]`)
	if c, err := a.svc.RequestConfirmation(t.Context(), mcpoauth.OriginOf(a.p), records, mcpoauth.Actor{}); err != nil || c.ID == withItems.ID {
		t.Errorf("other records: %+v, %v", c, err)
	} else {
		a.decide(c, false)
	}

	// A change that runs at once waits for nobody: it is stored at the limit,
	// and takes no place.
	a.must(1)
	a.refused()
	for range 2 {
		if _, err := a.svc.RecordChange(t.Context(), mcpoauth.OriginOf(a.p), records); err != nil {
			t.Errorf("a change at once: %v", err)
		}
	}
	if le := a.refused(); len(le.Waiting) != mcpoauthdom.MaxWaitingConfirmations {
		t.Errorf("%d wait after changes at once", len(le.Waiting))
	}
	a.decide(a.oldest(), false)
	changed = ask(a, "report_fix", "one", "text", says("critical"))

	// Answered, it is over: asking again is a new request.
	a.decide(changed, true)
	if c := ask(a, "report_fix", "one", "text", says("critical")); c.ID == changed.ID {
		t.Error("an answered request was given again")
	}
}

// A request about to end is not given again: its page would close while the
// person reads it. The new one takes its place and still counts for the hour.
func TestConfirmations_ARequestAboutToEndIsReplaced(t *testing.T) {
	h := newHarness(t)
	a := h.asker(h.member(h.tenant, "owner"), h.tenant)
	start := time.Now().UTC().Truncate(time.Second)
	now := start
	mcpoauth.SetClock(a.svc, func() time.Time { return now })
	ask := func(after time.Duration) *mcpoauth.PendingConfirmation {
		t.Helper()
		now = start.Add(after)
		c, err := a.ask("the same")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := ask(0)
	if c := ask(12*time.Minute + 59*time.Second); c.ID != first.ID || c.EndsIn != 2*time.Minute+time.Second {
		t.Errorf("at 12:59: %+v, want the same request with 2:01 left", c)
	}
	c := ask(13*time.Minute + 30*time.Second)
	if c.ID == first.ID || c.EndsIn != mcpoauthdom.ConfirmationTTL {
		t.Errorf("at 13:30: %+v, want a new request", c)
	}
	a.must(mcpoauthdom.MaxWaitingConfirmations - 1)
	for _, w := range a.refused().Waiting {
		if w.ID.String() == first.ID {
			t.Error("the replaced request still waits")
		}
	}
	if n := a.stored(); n != mcpoauthdom.MaxWaitingConfirmations+1 {
		t.Errorf("%d stored, want the replaced one kept for the count of the hour", n)
	}
}

func TestConfirmations_CallsThatCrossShareOneRequest(t *testing.T) {
	h := newHarness(t)
	a := h.asker(h.member(h.tenant, "owner"), h.tenant)
	ids := make([]string, 12)
	var wg sync.WaitGroup
	for i := range ids {
		wg.Go(func() {
			if c, err := a.ask("the same"); err == nil {
				ids[i] = c.ID
			}
		})
	}
	wg.Wait()
	for _, id := range ids {
		if id == "" || id != ids[0] {
			t.Fatalf("not one request: %q", ids)
		}
	}
	if n := a.stored(); n != 1 {
		t.Errorf("%d stored, want 1", n)
	}
}
