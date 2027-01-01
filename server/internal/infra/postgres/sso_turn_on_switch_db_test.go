package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/organizationsetup"
	"github.com/openctemio/openctem/server/pkg/domain/identityprovider"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	switchOn  = `{"owners": true, "asked": true}`
	switchOff = `{"owners": false, "asked": true}`
)

// storeSwitch is the write of an administrator's change.
const storeSwitch = `INSERT INTO platform_settings (key, value, version, source, updated_at)
	VALUES ($1, $2, 1, 'console', NOW())
	ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, version = platform_settings.version + 1`

// ownSwitch stores value, when there is one, in this organization's switch.
func (f *connectionFixture) ownSwitch(t *testing.T, value string) {
	t.Helper()
	t.Cleanup(func() { f.exec(t, `DELETE FROM platform_settings WHERE key = $1`, f.setupKey()) })
	if value != "" {
		f.exec(t, storeSwitch, f.setupKey(), value)
	}
}

func (f *connectionFixture) unchanged(t *testing.T) {
	t.Helper()
	var client string
	var drafts int
	if err := f.db.QueryRowContext(context.Background(), `
		SELECT (SELECT client_id FROM tenant_identity_providers WHERE tenant_id = $1 AND provider = 'entra_id'),
		       (SELECT COUNT(*) FROM tenant_sso_drafts WHERE tenant_id = $1)`,
		f.tenant.String()).Scan(&client, &drafts); err != nil {
		t.Fatal(err)
	}
	if client != "old-client" || drafts != 1 {
		t.Fatalf("the refused turn-on wrote: client %q, drafts %d", client, drafts)
	}
}

func TestTurnOn_ReadsTheRealSwitchByDefault(t *testing.T) {
	if got := NewSSOTurnOnRepository(nil).setupKey; got != organizationsetup.SettingKey {
		t.Fatalf("turn-on reads %q", got)
	}
}

func TestTurnOn_AgainstThePlatformSwitch(t *testing.T) {
	ctx := context.Background()
	// Nothing stored means owners may; the switch-off then adds the value.
	for name, stored := range map[string]string{"stored on": switchOn, "nothing stored": ""} {
		t.Run(name+", switched off first", func(t *testing.T) {
			f, _, d := replacement(t, "switch-first")
			f.ownSwitch(t, stored)
			off, err := f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = off.Rollback() }()
			if _, err := off.ExecContext(ctx, storeSwitch, f.setupKey(), switchOff); err != nil {
				t.Fatal(err)
			}
			on := async(func() error {
				_, err := f.turnOns().TurnOn(ctx, f.turnOnOf(t, d, nil, nil))
				return err
			})
			mustWait(t, "turn on", on)
			if err := off.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "turn on", on); !errors.Is(err, organizationsetup.ErrSetByPlatform) {
				t.Fatalf("turn on after the switch-off: %v", err)
			}
			f.unchanged(t)
		})
		t.Run(name+", turned on first", func(t *testing.T) {
			f, _, d := replacement(t, "switch-second")
			f.ownSwitch(t, stored)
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
				_, err := f.db.ExecContext(ctx, storeSwitch, f.setupKey(), switchOff)
				return err
			})
			mustWait(t, "switch off", off)
			close(release)
			if err := result(t, "turn on", on); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "switch off", off); err != nil {
				t.Fatal(err)
			}
		})
	}
	for name, value := range map[string]string{
		"never asked": `{"owners": true, "asked": false}`,
		"unreadable":  `{"owners": "yes", "asked": true}`,
		"empty":       `null`,
	} {
		t.Run(name, func(t *testing.T) {
			f, _, d := replacement(t, "switch-value")
			f.ownSwitch(t, value)
			_, err := f.turnOns().TurnOn(ctx, f.turnOnOf(t, d, nil, nil))
			if !errors.Is(err, organizationsetup.ErrSetByPlatform) {
				t.Fatalf("turn on with %s: %v", value, err)
			}
			f.unchanged(t)
		})
	}
}

func (f *connectionFixture) disconnects() *SSODisconnectRepository {
	return NewSSODisconnectRepository(&DB{DB: f.db}).ReadSetupFrom(f.setupKey())
}

// offConnection is an organization whose connection is off, so that removing it
// never depends on how its owner signs in.
func offConnection(t *testing.T, label string) (*connectionFixture, shared.ID) {
	t.Helper()
	f, id, _ := replacement(t, label)
	f.exec(t, `UPDATE tenant_identity_providers SET is_active = FALSE WHERE id = $1`, id.String())
	return f, id
}

func TestDisconnect_ReadsTheRealSwitchByDefault(t *testing.T) {
	if got := NewSSODisconnectRepository(nil).setupKey; got != organizationsetup.SettingKey {
		t.Fatalf("disconnect reads %q", got)
	}
}

func TestDisconnect_AgainstThePlatformSwitch(t *testing.T) {
	ctx := context.Background()
	for name, stored := range map[string]string{"stored on": switchOn, "nothing stored": ""} {
		t.Run(name+", switched off first", func(t *testing.T) {
			f, id := offConnection(t, "cut-switch-first")
			f.ownSwitch(t, stored)
			off, err := f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = off.Rollback() }()
			if _, err := off.ExecContext(ctx, storeSwitch, f.setupKey(), switchOff); err != nil {
				t.Fatal(err)
			}
			cut := async(func() error {
				_, err := f.disconnects().Disconnect(ctx, identityprovider.Disconnection{
					TenantID: f.tenant, ConnectionID: id, ActorID: f.owner})
				return err
			})
			mustWait(t, "disconnect", cut)
			if err := off.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "disconnect", cut); !errors.Is(err, organizationsetup.ErrSetByPlatform) {
				t.Fatalf("disconnect after the switch-off: %v", err)
			}
			var left int
			if err := f.db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM tenant_identity_providers WHERE tenant_id = $1 AND id = $2`,
				f.tenant.String(), id.String()).Scan(&left); err != nil || left != 1 {
				t.Fatalf("the refused disconnect removed the connection: %d %v", left, err)
			}
		})
		t.Run(name+", disconnected first", func(t *testing.T) {
			f, id := offConnection(t, "cut-switch-second")
			f.ownSwitch(t, stored)
			// A sign-in holds the gate, so the removal stops after it read
			// the switch, with nothing committed.
			gate, err := f.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = gate.Rollback() }()
			if _, err := gate.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared(`+signInGateSQL+`)`, id.String()); err != nil {
				t.Fatal(err)
			}
			cut := async(func() error {
				_, err := f.disconnects().Disconnect(ctx, identityprovider.Disconnection{
					TenantID: f.tenant, ConnectionID: id, ActorID: f.owner})
				return err
			})
			mustWait(t, "disconnect", cut)
			off := async(func() error {
				_, err := f.db.ExecContext(ctx, storeSwitch, f.setupKey(), switchOff)
				return err
			})
			mustWait(t, "switch off", off)
			if err := gate.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "disconnect", cut); err != nil {
				t.Fatal(err)
			}
			if err := result(t, "switch off", off); err != nil {
				t.Fatal(err)
			}
		})
	}
}
