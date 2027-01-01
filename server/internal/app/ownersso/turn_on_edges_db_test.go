package ownersso_test

// Edge cases of preparing and turning on: a secret past its date, an old
// test, what the owner sees of a Google test, and creations at the same time.

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/ownersso"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
)

func TestTurnOn_ExpiredSecret(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("expired")
	d, r := w.tested(a, entraInput())
	w.exec(`UPDATE tenant_sso_drafts SET client_secret_expires_on = CURRENT_DATE - 2 WHERE tenant_id = $1`, org.String())
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrSecretExpired) {
		t.Fatalf("an expired secret: %v", err)
	}
	if w.proofs.used() != 0 || w.connections(org) != 0 || w.drafts(org) != 1 {
		t.Fatal("something was proved or written")
	}
}

func TestTurnOn_TestTooOld(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("oldtest")
	d, r := w.tested(a, entraInput())
	w.passed(a, d, ssodraft.TestValidFor+time.Minute)
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrTestNeeded) {
		t.Fatalf("an old test: %v", err)
	}
	if w.proofs.used() != 0 || w.connections(org) != 0 {
		t.Fatal("something was proved or written")
	}
	// Just inside the limit it turns on.
	w.passed(a, d, ssodraft.TestValidFor-time.Hour)
	if _, err := w.turnOn(a, d, w.review(a, d)); err != nil {
		t.Fatal(err)
	}
}

// The owner sees the workspace the test signed in to, and a test with another
// one after that is not what they saw.
func TestReview_ShowsWorkspaceOfTheTest(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("workspace")
	d, r := w.tested(a, googleInput())
	if r.Test.WorkspaceDomain != "example.com" {
		t.Fatalf("review: %+v", r.Test)
	}
	ok, err := postgres.NewSSODraftRepository(w.db).RecordPass(w.ctx, org, idOf(t, d.ID), d.Revision,
		ssodraft.Test{By: a.UserID, Account: "someone@example.org", WorkspaceDomain: "example.org", At: time.Now()})
	if err != nil || !ok {
		t.Fatalf("record pass: %v %v", ok, err)
	}
	if got := w.review(a, d).Test.WorkspaceDomain; got != "example.org" {
		t.Fatalf("the review shows %q", got)
	}
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ssodraft.ErrChanged) || w.connections(org) != 0 {
		t.Fatalf("turned on after another workspace was tested: %v", err)
	}
}

// A new revision with what was seen of the old one is refused.
func TestApproval_OldSeenNewRevision(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("oldseen")
	d, r := w.tested(a, entraInput())
	in := entraInput()
	in.ClientID = clientB
	edited, err := w.service(w.store()).Edit(w.ctx, a, idOf(t, d.ID), d.Revision, in, audit(a))
	if err != nil {
		t.Fatal(err)
	}
	w.passed(a, edited, time.Minute)
	_, err = w.service(w.store()).TurnOn(w.ctx, a, idOf(t, d.ID),
		ownersso.TurnOnInput{Revision: edited.Revision, Seen: r.Seen(), TOTP: goodCode}, audit(a))
	if !errors.Is(err, ssodraft.ErrChanged) {
		t.Fatalf("old seen, new revision: %v", err)
	}
	if w.connections(org) != 0 {
		t.Fatal("a connection was written")
	}
}

// Creations at the same time leave one draft.
func TestDraft_CreatedAtOnce(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("atonce")
	var made, refused atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			_, err := w.service(w.store()).Prepare(w.ctx, a, entraInput(), audit(a))
			switch {
			case err == nil:
				made.Add(1)
			case errors.Is(err, ssodraft.ErrExists):
				refused.Add(1)
			default:
				t.Errorf("prepare: %v", err)
			}
		})
	}
	wg.Wait()
	if made.Load() != 1 || refused.Load() != 49 || w.drafts(org) != 1 {
		t.Fatalf("made %d, refused %d, drafts %d", made.Load(), refused.Load(), w.drafts(org))
	}
}

// The switch is read again where the connection is written: one that went off
// after the first read still refuses.
func TestOwnerSetup_SwitchOffAfterTheFirstRead(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("switch-late")
	d, r := w.tested(a, entraInput())
	w.exec(`INSERT INTO platform_settings (key, value, version, source, updated_at)
		VALUES ($1, '{"owners": false, "asked": true}', 1, 'console', NOW())`, w.setupKey)
	t.Cleanup(func() { w.exec(`DELETE FROM platform_settings WHERE key = $1`, w.setupKey) })
	// The first read still says owners may.
	if _, err := w.turnOn(a, d, r); !errors.Is(err, ownersso.ErrSetByPlatform) {
		t.Fatalf("turn on after the switch-off: %v", err)
	}
	if w.connections(org) != 0 || w.drafts(org) != 1 {
		t.Fatalf("connections %d, drafts %d", w.connections(org), w.drafts(org))
	}
}

// goneAfterTurnOn cancels the request as soon as the turn-on is committed.
type goneAfterTurnOn struct {
	ssodraft.TurnOnStore
	cancel context.CancelFunc
}

func (s goneAfterTurnOn) TurnOn(ctx context.Context, turnOn ssodraft.TurnOn) (*ssodraft.TurnedOn, error) {
	done, err := s.TurnOnStore.TurnOn(ctx, turnOn)
	s.cancel()
	return done, err
}

func TestTurnOn_ToldAfterTheRequestIsGone(t *testing.T) {
	w := newWorld(t)
	org, a := w.organizationWithOwner("gone")
	d, r := w.tested(a, entraInput())
	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	events, notices := len(w.rec.events), len(w.rec.notices)
	s := w.service(w.store(), func(deps *ownersso.Deps) {
		deps.TurnOns = goneAfterTurnOn{TurnOnStore: deps.TurnOns, cancel: cancel}
	})
	out, err := s.TurnOn(ctx, a, idOf(t, d.ID),
		ownersso.TurnOnInput{Revision: r.Revision, Seen: r.Seen(), TOTP: goodCode}, audit(a))
	if err != nil || out.Connection == nil || w.connections(org) != 1 {
		t.Fatalf("turn on: %+v %v", out, err)
	}
	if len(w.rec.events)-events != 1 || len(w.rec.notices)-notices != 1 || w.rec.deadCtxs != 0 {
		t.Errorf("after the request was gone: events=%d notices=%d on a canceled context=%d",
			len(w.rec.events)-events, len(w.rec.notices)-notices, w.rec.deadCtxs)
	}
}
