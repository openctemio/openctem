package tenant_test

import (
	"context"
	"errors"
	"testing"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	notificationdom "github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The organization's switch for checking whether keys found in source code
// still work: off until an owner turns it on, audited and announced on every
// change, and the server can forbid it but never turn it on.

const keyCheckAudit = "tenant.leaked_key_check_changed"

type keyCheckAdmins struct {
	tenantdom.LifecycleRepository
	ids []shared.ID
}

func (a keyCheckAdmins) ActiveAdminIDs(context.Context, shared.ID) ([]shared.ID, error) {
	return a.ids, nil
}

type keyCheckNotices struct {
	got []notificationdom.NotificationParams
}

func (n *keyCheckNotices) Notify(_ context.Context, p notificationdom.NotificationParams) error {
	n.got = append(n.got, p)
	return nil
}

func setKeyCheck(f *settingsFixture, on bool, actx auditapp.AuditContext) error {
	_, err := f.svc.UpdateSecuritySettings(context.Background(), f.tenantID,
		tenantapp.UpdateSecuritySettingsInput{CheckLeakedKeys: &on}, actx)
	return err
}

func keyCheckOn(t *testing.T, f *settingsFixture) bool {
	t.Helper()
	id, err := shared.IDFromString(f.tenantID)
	if err != nil {
		t.Fatal(err)
	}
	return f.svc.KeyCheckOn(context.Background(), id)
}

func TestKeyCheckDefaultsOff(t *testing.T) {
	f := newSettingsFixture(t)
	if keyCheckOn(t, f) {
		t.Fatal("a new organization checks keys")
	}
	// Saving something else does not turn it on.
	if _, err := f.svc.UpdateSecuritySettings(context.Background(), f.tenantID,
		tenantapp.UpdateSecuritySettingsInput{JITRequiresApproval: boolPtr(true)}, noAudit()); err != nil {
		t.Fatal(err)
	}
	if keyCheckOn(t, f) || f.section(t, "security")["check_leaked_keys"] == true {
		t.Fatal("another save turned key checking on")
	}
	// An organization that cannot be read is off.
	if f.svc.KeyCheckOn(context.Background(), shared.NewID()) {
		t.Fatal("unknown organization is on")
	}
}

func TestKeyCheckToggleAuditedAndOwnersTold(t *testing.T) {
	f, actor := newAuditedSettingsFixture(t)
	other := shared.NewID()
	actorID, err := shared.IDFromString(actor)
	if err != nil {
		t.Fatal(err)
	}
	notices := &keyCheckNotices{}
	f.svc.SetLifecycleRepository(keyCheckAdmins{ids: []shared.ID{actorID, other}})
	f.svc.SetLifecycleNotifier(notices)
	actx := auditapp.AuditContext{ActorID: actor}

	for _, tc := range []struct {
		on   bool
		code string
	}{{true, "settings.key_check_on"}, {false, "settings.key_check_off"}} {
		notices.got = nil
		if err := setKeyCheck(f, tc.on, actx); err != nil {
			t.Fatalf("set %v: %v", tc.on, err)
		}
		if keyCheckOn(t, f) != tc.on {
			t.Fatalf("key check = %v, want %v", !tc.on, tc.on)
		}
		row := lastAudit(t, f.raw, f.tenantID, keyCheckAudit)
		if row.severity != "critical" {
			t.Errorf("%s severity = %s, want critical", tc.code, row.severity)
		}
		// One notice, to the other owner or administrator, not to the actor.
		if len(notices.got) != 1 {
			t.Fatalf("%s: %d notices, want 1", tc.code, len(notices.got))
		}
		n := notices.got[0]
		if n.AudienceID == nil || *n.AudienceID != other || n.Message == nil || n.Message.Code != tc.code || n.URL != "/settings/leaked-credentials" {
			t.Errorf("notice = %+v message = %+v", n, n.Message)
		}
	}

	// Saving the value it already has records and tells nothing.
	notices.got = nil
	var before int
	count := func() (n int) {
		if err := f.raw.QueryRowContext(context.Background(), `SELECT count(*) FROM audit_logs WHERE tenant_id=$1 AND action=$2`,
			f.tenantID, keyCheckAudit).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before = count()
	if err := setKeyCheck(f, false, actx); err != nil {
		t.Fatal(err)
	}
	if count() != before || len(notices.got) != 0 {
		t.Errorf("an unchanged value was recorded or announced")
	}
}

func TestInstallForbidWins(t *testing.T) {
	f := newSettingsFixture(t)
	if err := setKeyCheck(f, true, noAudit()); err != nil {
		t.Fatal(err)
	}
	f.svc.SetKeyCheckForbidden(true)
	if !f.svc.KeyCheckForbidden() || keyCheckOn(t, f) {
		t.Fatal("the server forbids checking keys, but it is still on")
	}
	// The organization's own choice is kept, and it can still turn it off.
	if f.section(t, "security")["check_leaked_keys"] != true {
		t.Fatal("the stored choice was rewritten")
	}
	if err := setKeyCheck(f, false, noAudit()); err != nil {
		t.Fatalf("turning it off while forbidden: %v", err)
	}
}

func TestInstallCannotEnableForTenant(t *testing.T) {
	f := newSettingsFixture(t)
	// Allowing it on the server turns nothing on for an organization.
	f.svc.SetKeyCheckForbidden(false)
	if keyCheckOn(t, f) {
		t.Fatal("the server turned key checking on")
	}
	// While forbidden, an organization cannot turn it on.
	f.svc.SetKeyCheckForbidden(true)
	err := setKeyCheck(f, true, noAudit())
	if !errors.Is(err, tenantapp.ErrKeyCheckForbidden) || !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("err = %v, want ErrKeyCheckForbidden", err)
	}
	f.svc.SetKeyCheckForbidden(false)
	if keyCheckOn(t, f) {
		t.Fatal("a refused change was stored")
	}
}
