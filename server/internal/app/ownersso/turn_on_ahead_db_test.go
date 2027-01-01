package ownersso_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

// A replacement keeps the connection's domains, admission and role, so the
// review shows them, and asks who gets in without narrowing to the domain of
// the test.
func TestReview_ReplacementShowsWhatItKeeps(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("kept")
	w.replaced(org, false)
	_, r := w.tested(a, entraInput())
	if !slices.Equal(r.KeptDomains, []string{"example.com", "example.org"}) ||
		r.KeptRole != "member" || r.KeptAutoProvision || r.KeptOn {
		t.Fatalf("kept: %+v", *r)
	}

	org2, b := w.organizationWithOwner("kept-ws")
	w.google(org2)
	w.admissions.same = true
	var asked []string
	w.admissions.onNew = func(_ context.Context, workspace string) error {
		asked = append(asked, workspace)
		return nil
	}
	w.tested(b, googleInput())
	if !slices.Equal(asked, []string{""}) {
		t.Fatalf("new people asked with %q", asked)
	}
}

// What the replacement keeps is part of what the owner approved: a change to
// any of it between the review and the turn-on is refused.
func TestTurnOn_ReplacedConnectionChangedSinceReview(t *testing.T) {
	for name, change := range map[string]string{
		"domains":        `allowed_domains = '{example.com,example.org,example.net}'`,
		"role":           `default_role = 'viewer'`,
		"admission":      `auto_provision = TRUE`,
		"switched on":    `is_active = TRUE`,
		"domain removed": `allowed_domains = '{example.com}'`,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			org, a := w.organizationWithOwner("kept-changed")
			id := w.replaced(org, false)
			d, r := w.tested(a, entraInput())
			w.exec(`UPDATE tenant_identity_providers SET `+change+` WHERE id = $1`, id.String())
			if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrChanged) {
				t.Fatalf("turn on: %v", err)
			}
			if w.drafts(org) != 1 {
				t.Fatal("the draft is gone")
			}
		})
	}
}

// Who gets in is read through the pool, so it is never asked while the
// transaction holds a connection: more turn-ons than connections all finish.
func TestTurnOn_WaitsForNoSecondDatabaseConnection(t *testing.T) {
	w := newWorld(t)
	type prepared struct {
		a ownersso.Actor
		d *ownersso.Draft
		r *ssodraft.Review
	}
	const turnOns = 6
	all := make([]prepared, 0, turnOns)
	orgs := make([]shared.ID, 0, turnOns)
	for range turnOns {
		org, a := w.organizationWithOwner("pool")
		d, r := w.tested(a, entraInput())
		all, orgs = append(all, prepared{a, d, r}), append(orgs, org)
	}
	w.admissions.onNew = func(ctx context.Context, _ string) error {
		_, err := w.sql.ExecContext(ctx, `SELECT pg_sleep(0.05)`)
		return err
	}
	w.sql.SetMaxOpenConns(2)
	defer w.sql.SetMaxOpenConns(0)

	ctx, cancel := context.WithTimeout(w.ctx, 30*time.Second)
	defer cancel()
	s := w.service(w.store())
	errs := make([]error, turnOns)
	var wg sync.WaitGroup
	for i, p := range all {
		id := idOf(t, p.d.ID)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.TurnOn(ctx, p.a, id,
				ownersso.TurnOnInput{Revision: p.r.Revision, Seen: p.r.Seen(), TOTP: goodCode}, audit(p.a))
		}()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("turn on %d: %v", i, err)
		}
		if w.connections(orgs[i]) != 1 {
			t.Fatalf("organization %d: %d connections", i, w.connections(orgs[i]))
		}
	}
}

// The room for one more connection is asked right before the transaction. A
// connection added after that is a change, and refuses.
func TestTurnOn_ConnectionAddedWhileAsked(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("added")
	d, r := w.tested(a, entraInput())
	asked := 0
	w.admissions.onRoom = func() {
		// The second question is the one right before the transaction.
		if asked++; asked == 2 {
			w.okta(org, false)
		}
	}
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("turn on: %v (room asked %d times)", err, asked)
	}
	if w.connections(org) != 1 || w.drafts(org) != 1 {
		t.Fatalf("connections %d, drafts %d", w.connections(org), w.drafts(org))
	}
}

// The plan counts SAML connections too, so one added after the question about
// room is a change.
func TestTurnOn_SAMLConnectionAddedWhileAsked(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("added-saml")
	d, r := w.tested(a, entraInput())
	asked := 0
	w.admissions.onRoom = func() {
		if asked++; asked == 2 {
			w.exec(`INSERT INTO saml_providers (id, tenant_id, idp_entity_id, idp_sso_url, idp_certificate, enabled)
				VALUES ($1, $2, 'https://idp.example.com/entity', 'https://idp.example.com/sso', 'certificate', false)`,
				shared.NewID().String(), org.String())
		}
	}
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("turn on: %v (room asked %d times)", err, asked)
	}
	if w.connections(org) != 0 || w.drafts(org) != 1 {
		t.Fatalf("connections %d, drafts %d", w.connections(org), w.drafts(org))
	}
}
