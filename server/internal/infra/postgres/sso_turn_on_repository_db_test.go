package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ssodraft"
	"github.com/openctemio/openctem/server/pkg/domain/ssolock"
)

// blockedFor is how long a call that must wait is watched.
const blockedFor = 500 * time.Millisecond

func turnOnReview(_ context.Context, f *ssodraft.Facts) (ssodraft.Review, error) {
	return ssodraft.Review{DraftID: f.Draft.ID, Revision: f.Draft.Revision, ClientID: f.Draft.ClientID}, nil
}

// turnOnOf asks to turn on the draft as the fixture's owner saw it. held, when
// not nil, is closed once the transaction holds its locks; it then waits for
// release.
func (f *connectionFixture) turnOnOf(t *testing.T, d *ssodraft.Draft, held, release chan struct{}) ssodraft.TurnOn {
	t.Helper()
	seen, _ := turnOnReview(context.Background(), &ssodraft.Facts{Draft: d})
	return ssodraft.TurnOn{
		TenantID: f.tenant, DraftID: d.ID, ActorID: f.owner, Revision: d.Revision, Seen: seen.Seen(), Now: time.Now(),
		Review: func(ctx context.Context, facts *ssodraft.Facts) (ssodraft.Review, error) {
			if held != nil {
				close(held)
				<-release
			}
			return turnOnReview(ctx, facts)
		},
		SameWorkspace: func(context.Context, *ssodraft.Replaced, string) (bool, error) { return true, nil },
		Room:          func(context.Context) error { return nil },
	}
}

func (f *connectionFixture) turnOns() *SSOTurnOnRepository {
	return NewSSOTurnOnRepository(&DB{DB: f.db}).ReadSetupFrom(f.setupKey())
}

// setupKey is a platform switch of this organization, so a test of another
// package that turns the real one off does not reach these tests.
func (f *connectionFixture) setupKey() string { return "test.organization_setup." + f.tenant.String() }

// async runs fn and hands over what it returned.
func async(fn func() error) chan error {
	done := make(chan error, 1)
	go func() { done <- fn() }()
	return done
}

func mustWait(t *testing.T, what string, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("%s did not wait: %v", what, err)
	case <-time.After(blockedFor):
	}
}

func result(t *testing.T, what string, done chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		t.Fatalf("%s did not return", what)
		return nil
	}
}

func (f *connectionFixture) isOn(t *testing.T, id shared.ID) bool {
	t.Helper()
	var on bool
	if err := f.db.QueryRowContext(context.Background(),
		`SELECT is_active FROM tenant_identity_providers WHERE tenant_id = $1 AND id = $2`,
		f.tenant.String(), id.String()).Scan(&on); err != nil {
		t.Fatal(err)
	}
	return on
}

// replacement is a connection that is on and a tested draft that would change it.
func replacement(t *testing.T, label string) (*connectionFixture, shared.ID, *ssodraft.Draft) {
	t.Helper()
	f := newConnectionFixture(t, label)
	id := shared.NewID()
	f.exec(t, `INSERT INTO tenant_identity_providers
		(id, tenant_id, provider, display_name, client_id, client_secret_encrypted, tenant_identifier, allowed_domains, is_active)
		VALUES ($1, $2, 'entra_id', 'Microsoft', 'old-client', 'sealed', $3, '{example.com}', TRUE)`,
		id.String(), f.tenant.String(), connectionTestDirectory)
	return f, id, f.pass(t, f.draft(t, identityprovider.ProviderEntraID))
}

func TestTurnOn_AgainstEmergencyOff(t *testing.T) {
	ctx := context.Background()
	for name, lock := range map[string]bool{"turn off": false, "turn off and lock": true} {
		t.Run(name+" first", func(t *testing.T) {
			f, id, d := replacement(t, "turnon-off-first")
			// A sign-in holds the gate, so the turn-off stops with the
			// organization held and nothing committed.
			gate, err := f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.Rollback() }()
			if _, err := gate.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(`+signInGateSQL+`)`, id.String()); err != nil {
				t.Fatal(err)
			}
			off := async(func() error {
				_, err := NewSSOLockRepository(&DB{DB: f.db}).TurnOff(ctx, ssolock.TurnOff{TenantID: f.tenant,
					ConnectionID: id.String(), Lock: lock, Reason: "incident", By: f.owner, At: time.Now()})
				return err
			})
			mustWait(t, "turn off", off)
			on := async(func() error {
				_, err := f.turnOns().TurnOn(ctx, f.turnOnOf(t, d, nil, nil))
				return err
			})
			mustWait(t, "turn on", on)
			if err := gate.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "turn off", off); err != nil {
				t.Fatal(err)
			}
			err = result(t, "turn on", on)
			want := ssodraft.ErrChanged
			if lock {
				want = ssolock.ErrLocked
			}
			if !errors.Is(err, want) || f.isOn(t, id) {
				t.Fatalf("turn on after the turn-off: %v, on %v", err, f.isOn(t, id))
			}
		})
		t.Run(name+" second", func(t *testing.T) {
			f, id, d := replacement(t, "turnon-on-first")
			held, release := make(chan struct{}), make(chan struct{})
			on := async(func() error {
				_, err := f.turnOns().TurnOn(ctx, f.turnOnOf(t, d, held, release))
				return err
			})
			select {
			case <-held:
			case err := <-on:
				t.Fatalf("turn on ended early: %v", err)
			}
			off := async(func() error {
				_, err := NewSSOLockRepository(&DB{DB: f.db}).TurnOff(ctx, ssolock.TurnOff{TenantID: f.tenant,
					ConnectionID: id.String(), Lock: lock, Reason: "incident", By: f.owner, At: time.Now()})
				return err
			})
			mustWait(t, "turn off", off)
			close(release)
			if err := result(t, "turn on", on); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "turn off", off); err != nil {
				t.Fatal(err)
			}
			if f.isOn(t, id) {
				t.Fatal("the connection is on after the turn-off")
			}
		})
	}
}

func TestTurnOn_OwnerCheckedInTransaction(t *testing.T) {
	ctx := context.Background()
	const demote = `UPDATE tenant_members SET role = 'admin' WHERE tenant_id = $1 AND user_id = $2`

	t.Run("demoted first", func(t *testing.T) {
		f, id, d := replacement(t, "turnon-demoted")
		tx, err := f.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, demote, f.tenant.String(), f.owner.String()); err != nil {
			t.Fatal(err)
		}
		on := async(func() error {
			_, err := f.turnOns().TurnOn(ctx, f.turnOnOf(t, d, nil, nil))
			return err
		})
		mustWait(t, "turn on", on)
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := result(t, "turn on", on); !errors.Is(err, identityprovider.ErrActorNotOwner) {
			t.Fatalf("turn on by a demoted owner: %v", err)
		}
		var client string
		if err := f.db.QueryRowContext(ctx, `SELECT client_id FROM tenant_identity_providers WHERE tenant_id = $1 AND id = $2`,
			f.tenant.String(), id.String()).Scan(&client); err != nil || client != "old-client" {
			t.Fatalf("the connection changed: %q %v", client, err)
		}
	})

	t.Run("turned on first", func(t *testing.T) {
		f, _, d := replacement(t, "turnon-first")
		held, release := make(chan struct{}), make(chan struct{})
		on := async(func() error {
			_, err := f.turnOns().TurnOn(ctx, f.turnOnOf(t, d, held, release))
			return err
		})
		select {
		case <-held:
		case err := <-on:
			t.Fatalf("turn on ended early: %v", err)
		}
		demoted := async(func() error {
			_, err := f.db.ExecContext(ctx, demote, f.tenant.String(), f.owner.String())
			return err
		})
		mustWait(t, "demotion", demoted)
		close(release)
		if err := result(t, "turn on", on); err != nil {
			t.Fatal(err)
		}
		if err := result(t, "demotion", demoted); err != nil {
			t.Fatal(err)
		}
	})
}
