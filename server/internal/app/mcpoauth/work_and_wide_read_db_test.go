package mcpoauth_test

// The two choices of the consent page that decide a scope, answered together:
// the kinds of work (mcp:work.take) and "Read for you" (mcp:read). Neither may
// bring back what the other left out.
//
// DB-gated: DATABASE_URL must point at a migrated *_test database.

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// memAgreements keeps what one person agreed to with one application.
type memAgreements struct {
	agreed []aiagentwork.Kind
	stored int
}

func (m *memAgreements) Agreement(_ context.Context, _, _, client shared.ID) (aiagentwork.Connection, error) {
	return aiagentwork.Connection{Client: client, Agreed: m.agreed}, nil
}

func (m *memAgreements) Agree(_ context.Context, _, _, _ shared.ID, _ string, kinds []aiagentwork.Kind, _ mcpoauth.Actor) error {
	m.agreed, m.stored = kinds, m.stored+1
	return nil
}

// request reads what the request holds after the answer.
func (h *harness) request(id shared.ID) (status string, granted []string, code bool) {
	h.t.Helper()
	if err := h.db.QueryRowContext(context.Background(), `SELECT status, COALESCE(granted_scopes, '{}'), code_hash IS NOT NULL FROM mcp_oauth_requests WHERE id = $1`,
		id.String()).Scan(&status, pq.Array(&granted), &code); err != nil {
		h.t.Fatal(err)
	}
	return status, granted, code
}

func TestApproveChoice_WorkAndWideReadTogether(t *testing.T) {
	const (
		findings = "mcp:findings.read"
		wide     = "mcp:read"
		work     = "mcp:work.take"
		everyday = "mcp:read mcp:write"
	)
	yes, no := true, false
	on, off := []aiagentwork.Kind{aiagentwork.KindCheck}, []aiagentwork.Kind{}
	all := []string{"findings:read", "assets:read", "ai:work:assign_own"}
	every := append(slices.Clone(all), "findings:comment", "findings:status")
	for _, c := range []struct {
		name, asked string
		held        []string
		before      []aiagentwork.Kind
		kinds       []aiagentwork.Kind
		read        *bool
		level       mcpoauth.AccessLevel
		offered     bool
		want        []string
		err         error
	}{
		{name: "both on", asked: wideAndNarrow, held: all, kinds: on, read: &yes, offered: true, want: []string{findings, wide, work}},
		{name: "work alone", asked: wideAndNarrow, held: all, kinds: on, read: &no, offered: true, want: []string{findings, work}},
		{name: "reading alone", asked: wideAndNarrow, held: all, kinds: off, read: &yes, offered: true, want: []string{findings, wide}},
		{name: "both off", asked: wideAndNarrow, held: all, kinds: off, read: &no, offered: true, want: []string{findings}},

		{name: "work asked for by name and not ticked", asked: wideAndNarrow + " " + work, held: all, kinds: off, read: &yes, offered: true, want: []string{findings, wide}},
		{name: "work asked for by name and never agreed to", asked: wideAndNarrow + " " + work, held: all, read: &yes, offered: true, want: []string{findings, wide}},
		{name: "work taken away that was agreed before", asked: wideAndNarrow, held: all, before: on, kinds: off, read: &yes, offered: true, want: []string{findings, wide}},
		{name: "an older page answers neither", asked: wideAndNarrow, held: all, before: on, offered: true, want: []string{findings, work}},
		{name: "work agreed before stays, reading is taken away", asked: wideAndNarrow, held: all, before: on, read: &no, offered: true, want: []string{findings, work}},
		{name: "work is not narrower reading", asked: wide, held: all, kinds: on, want: []string{wide, work}},
		{name: "work is all the person can give", asked: wideAndNarrow, held: []string{"ai:work:assign_own"}, kinds: on, read: &yes, want: []string{work}},

		{name: "reading only, with work ticked", asked: everyday, held: every, kinds: on, level: mcpoauth.AccessRead, want: []string{wide}},
		{name: "reading only, with work agreed before", asked: everyday, held: every, before: on, level: mcpoauth.AccessRead, want: []string{wide}},
		{name: "proposing, with work agreed before", asked: everyday, held: every, before: on, level: mcpoauth.AccessPropose, want: []string{wide, "mcp:work", work}},

		{name: "nothing to give", asked: wideAndNarrow, held: []string{"integrations:read"}, kinds: off, read: &yes, err: mcpoauth.ErrNothingToGrant},
		{name: "the only scope is taken away", asked: wide, held: all, kinds: off, read: &no, err: mcpoauth.ErrNothingToGrant},
		{name: "nothing to give, and an older page", asked: wideAndNarrow, held: nil, before: on, err: mcpoauth.ErrNothingToGrant},
		{name: "work ticked without the right to it", asked: wideAndNarrow, held: []string{"integrations:read"}, kinds: on, read: &yes, err: aiagentwork.ErrOff},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			agreements := &memAgreements{agreed: c.before}
			h.svc.SetWork(agreements)
			user := h.member(h.tenant, "member", c.held...)
			id, view := h.consent(user, h.tenant, c.asked)
			if view.WideReadAvailable != c.offered {
				t.Errorf("the page offers the reading choice: %v, want %v", view.WideReadAvailable, c.offered)
			}
			to, err := h.svc.ApproveChoice(t.Context(), id, user, shared.MustIDFromString(h.tenant),
				mcpoauth.Choice{WideRead: c.read, Work: c.kinds, Level: c.level}, mcpoauth.Actor{})
			if !errors.Is(err, c.err) {
				t.Fatalf("the answer: %v, want %v", err, c.err)
			}
			status, granted, code := h.request(id)
			if c.err != nil {
				if to != "" || status != "pending" || len(granted) > 0 || code || agreements.stored > 0 {
					t.Errorf("a refused answer left: address %q, status %s, scopes %v, a code %v, %d agreements", to, status, granted, code, agreements.stored)
				}
				return
			}
			if c.level == mcpoauth.AccessRead && (agreements.stored > 0 || !slices.Equal(agreements.agreed, c.before)) {
				t.Errorf("reading only changed the agreement: %v", agreements.agreed)
			}
			if status != "approved" || !slices.Equal(granted, c.want) {
				t.Errorf("status %s with %v, want approved with %v", status, granted, c.want)
			}
		})
	}
}
