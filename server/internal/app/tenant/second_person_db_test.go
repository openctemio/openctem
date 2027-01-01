package tenant_test

// The second person settings against the real tables: who may change what,
// the 24 hour wait, the version check, unreadable settings, the audit rows
// and notices, and that the old save paths do the same. Requires
// DATABASE_URL.

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	tenantapp "github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type spFixture struct {
	*settingsFixture
	owner, admin string
	inApp        *recordingInApp
}

func newSecondPersonFixture(t *testing.T) *spFixture {
	t.Helper()
	base, _ := newAuditedSettingsFixture(t)
	f := &spFixture{settingsFixture: base, owner: shared.NewID().String(), admin: shared.NewID().String(), inApp: &recordingInApp{}}
	for uid, role := range map[string]string{f.owner: "owner", f.admin: "admin"} {
		if _, err := f.raw.ExecContext(context.Background(), `INSERT INTO users (id, email, name) VALUES ($1,$2,'Person')`, uid, uid+"@example.com"); err != nil {
			t.Fatalf("seed user: %v", err)
		}
		if _, err := f.raw.ExecContext(context.Background(), `INSERT INTO tenant_members (id, user_id, tenant_id, role, status, joined_at) VALUES ($1,$2,$3,$4,'active',now())`,
			shared.NewID().String(), uid, f.tenantID, role); err != nil {
			t.Fatalf("seed member: %v", err)
		}
	}
	db := &postgres.DB{DB: f.raw}
	f.svc.SetSecondPersonStore(postgres.NewSecondPersonRepository(db))
	owner, _ := shared.IDFromString(f.owner)
	f.svc.SetLifecycleRepository(adminLister{ids: []shared.ID{owner}})
	f.svc.SetLifecycleNotifier(f.inApp)
	return f
}

func (f *spFixture) view(t *testing.T, actor string) *tenantapp.SecondPersonView {
	t.Helper()
	v, err := f.svc.GetSecondPerson(context.Background(), f.tenantID, actor)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	return v
}

func item(t *testing.T, v *tenantapp.SecondPersonView, key string) tenantapp.SecondPersonItem {
	t.Helper()
	for _, it := range v.Items {
		if it.Key == key {
			return it
		}
	}
	t.Fatalf("no item %s", key)
	return tenantapp.SecondPersonItem{}
}

func (f *spFixture) save(t *testing.T, actor string, changes map[string]any, cancel ...string) error {
	t.Helper()
	p := tenantapp.SecondPersonPatch{Version: f.view(t, actor).Version, Changes: map[string]json.RawMessage{}, CancelPending: cancel}
	for k, v := range changes {
		raw, _ := json.Marshal(v)
		p.Changes[k] = raw
	}
	a := noAudit()
	a.ActorID = actor
	_, err := f.svc.UpdateSecondPerson(context.Background(), f.tenantID, p, a)
	return err
}

func (f *spFixture) audits(t *testing.T, action string) (n int, severity string) {
	t.Helper()
	if err := f.raw.QueryRowContext(context.Background(), `SELECT count(*), COALESCE(max(severity),'') FROM audit_logs WHERE tenant_id=$1 AND action=$2`,
		f.tenantID, action).Scan(&n, &severity); err != nil {
		t.Fatal(err)
	}
	return n, severity
}

func allWired(string) bool { return true }

func TestSecondPerson_UnwiredRuleIsNeitherOnNorOffAndCannotBeChanged(t *testing.T) {
	f := newSecondPersonFixture(t)
	if _, err := f.raw.ExecContext(context.Background(), `UPDATE tenants SET settings = '{"second_person":{"asset_owner":true}}' WHERE id=$1`, f.tenantID); err != nil {
		t.Fatal(err)
	}
	it := item(t, f.view(t, f.owner), tenantdom.SecondPersonAssetOwner)
	if it.Wired || it.Value != nil || it.Saved != true || it.CanRaise || it.CanLower {
		t.Fatalf("unwired item %+v", it)
	}
	for _, on := range []bool{true, false} {
		if err := f.save(t, f.owner, map[string]any{tenantdom.SecondPersonAssetOwner: on}); !errors.Is(err, tenantapp.ErrSecondPersonNotEnforced) {
			t.Errorf("save %t: %v, want not enforced", on, err)
		}
	}
	if got := f.section(t, "second_person"); got["asset_owner"] != true || got["pending_off"] != nil {
		t.Errorf("stored %v", got)
	}
}

func TestSecondPerson_AdminTurnsOnOwnerTurnsOffAfterADay(t *testing.T) {
	f := newSecondPersonFixture(t)
	f.svc.SetSecondPersonWired(allWired)
	const key = tenantdom.SecondPersonVerifyFix

	if err := f.save(t, f.admin, map[string]any{key: true}); err != nil {
		t.Fatalf("admin on: %v", err)
	}
	if it := item(t, f.view(t, f.admin), key); it.Value != true || it.CanLower || !it.CanRaise {
		t.Errorf("admin view %+v", it)
	}
	if err := f.save(t, f.admin, map[string]any{key: false}); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("admin off: %v, want forbidden", err)
	}
	f.inApp.take()

	start := time.Now()
	if err := f.save(t, f.owner, map[string]any{key: false}); err != nil {
		t.Fatalf("owner off: %v", err)
	}
	it := item(t, f.view(t, f.owner), key)
	if it.Value != true || it.PendingValue != false || it.PendingAt == nil || it.PendingAt.Before(start.Add(23*time.Hour+59*time.Minute)) {
		t.Fatalf("waiting view %+v", it)
	}
	if got := f.inApp.take(); len(got) == 0 {
		t.Error("scheduling a turn-off must tell the organization")
	}
	if n, sev := f.audits(t, "second_person.settings_changed"); n != 2 || sev != "high" {
		t.Errorf("audit rows %d severity %s, want 2 high", n, sev)
	}

	// Saved again: the time does not move.
	if err := f.save(t, f.owner, map[string]any{key: false}); err != nil {
		t.Fatal(err)
	}
	if again := item(t, f.view(t, f.owner), key); again.PendingAt == nil || !again.PendingAt.Equal(*it.PendingAt) {
		t.Errorf("re-save moved %v to %v", it.PendingAt, again.PendingAt)
	}

	// An administrator may keep it on.
	if err := f.save(t, f.admin, nil, key); err != nil {
		t.Fatalf("keep on: %v", err)
	}
	if kept := item(t, f.view(t, f.owner), key); kept.Value != true || kept.PendingAt != nil {
		t.Errorf("kept %+v", kept)
	}

	// The turn-off takes effect: written down once, told once.
	if err := f.save(t, f.owner, map[string]any{key: false}); err != nil {
		t.Fatal(err)
	}
	f.inApp.take()
	if _, err := f.svc.SettleSecondPerson(context.Background(), time.Now().Add(23*time.Hour)); err != nil {
		t.Fatalf("early settle: %v", err)
	}
	if got := f.section(t, "second_person"); got["verify_fix"] != true {
		t.Fatalf("settled early %v", got)
	}
	later := time.Now().Add(25 * time.Hour)
	if _, err := f.svc.SettleSecondPerson(context.Background(), later); err != nil {
		t.Fatalf("settle: %v", err)
	}
	if got := f.section(t, "second_person"); got["verify_fix"] != false || got["pending_off"] != nil {
		t.Errorf("settled %v", got)
	}
	if got := f.inApp.take(); len(got) == 0 {
		t.Error("taking effect must tell the organization")
	}
	if _, err := f.svc.SettleSecondPerson(context.Background(), later); err != nil {
		t.Fatal(err)
	}
	if got := f.inApp.take(); len(got) != 0 {
		t.Errorf("told twice: %v", got)
	}
}

func TestSecondPerson_StaleVersionUnknownAndReadOnlyKeys(t *testing.T) {
	f := newSecondPersonFixture(t)
	stale := f.view(t, f.owner).Version
	if err := f.save(t, f.owner, map[string]any{"fp_approval": "all"}); err != nil {
		t.Fatalf("raise: %v", err)
	}
	a := noAudit()
	a.ActorID = f.owner
	_, err := f.svc.UpdateSecondPerson(context.Background(), f.tenantID, tenantapp.SecondPersonPatch{
		Version: stale, Changes: map[string]json.RawMessage{"accept_approval": json.RawMessage(`"all"`)}}, a)
	if !errors.Is(err, tenantapp.ErrSecondPersonStale) {
		t.Errorf("stale: %v", err)
	}
	for _, key := range []string{"nonsense", "proof_to_close", "scan_approval"} {
		if err := f.save(t, f.owner, map[string]any{key: true}); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v, want validation error", key, err)
		}
	}
}

// One refused change refuses the whole save.
func TestSecondPerson_SaveIsAllOrNothing(t *testing.T) {
	f := newSecondPersonFixture(t)
	err := f.save(t, f.owner, map[string]any{"fp_approval": "all", tenantdom.SecondPersonAssetOwner: true})
	if !errors.Is(err, tenantapp.ErrSecondPersonNotEnforced) {
		t.Fatalf("want the unwired key to refuse the save, got %v", err)
	}
	if got := f.section(t, "finding_approvals"); got != nil {
		t.Errorf("stored %v", got)
	}
}

func TestSecondPerson_UnreadableSettingsAreAnError(t *testing.T) {
	for _, doc := range []string{
		`{"second_person":"broken"}`,
		`{"second_person":{"asset_owner":"yes"}}`,
		`{"finding_approvals":{"fp_approval":7}}`,
	} {
		f := newSecondPersonFixture(t)
		if _, err := f.raw.ExecContext(context.Background(), `UPDATE tenants SET settings = $2::jsonb WHERE id=$1`, f.tenantID, doc); err != nil {
			t.Fatal(err)
		}
		if v, err := f.svc.GetSecondPerson(context.Background(), f.tenantID, f.owner); !errors.Is(err, tenantdom.ErrSettingsSectionCorrupt) {
			t.Errorf("%s: view %+v err %v, want corrupt section error", doc, v, err)
		}
	}
}

func TestSecondPerson_AnotherOrganizationIsUntouched(t *testing.T) {
	f, other := newSecondPersonFixture(t), newSecondPersonFixture(t)
	f.svc.SetSecondPersonWired(allWired)
	if err := f.save(t, f.owner, map[string]any{"bulk_limit": true}); err != nil {
		t.Fatal(err)
	}
	if got := other.section(t, "second_person"); got != nil {
		t.Errorf("other organization stored %v", got)
	}
	// An owner of another organization is not an owner here.
	if err := f.save(t, other.owner, map[string]any{"bulk_limit": false}); !errors.Is(err, shared.ErrForbidden) {
		t.Errorf("foreign owner: %v", err)
	}
}

func TestSecondPerson_ExistingSettingsOneWriteAndTheirAudit(t *testing.T) {
	f := newSecondPersonFixture(t)
	if err := f.save(t, f.admin, map[string]any{
		"fp_approval": "all", "high_risk_automation": true, "content_install": true,
	}); err != nil {
		t.Fatalf("admin raises: %v", err)
	}
	for _, action := range []string{"finding_approval.settings_changed", "tenant.settings_updated", "content_catalog.settings_updated"} {
		if n, sev := f.audits(t, action); n != 1 || sev != "high" {
			t.Errorf("%s: %d rows severity %s", action, n, sev)
		}
	}
	v := f.view(t, f.owner)
	for key, want := range map[string]any{"fp_approval": "all", "high_risk_automation": true, "content_install": true} {
		if it := item(t, v, key); it.Value != want || !it.Wired {
			t.Errorf("%s: %+v", key, it)
		}
	}
	lower := map[string]any{"fp_approval": "off", "high_risk_automation": false, "content_install": false}
	for key, val := range lower {
		if err := f.save(t, f.admin, map[string]any{key: val}); !errors.Is(err, shared.ErrForbidden) {
			t.Errorf("admin lowers %s: %v", key, err)
		}
		if err := f.save(t, f.owner, map[string]any{key: val}); err != nil {
			t.Fatalf("owner lowers %s: %v", key, err)
		}
		if it := item(t, f.view(t, f.owner), key); it.PendingValue != val || it.PendingAt == nil || it.Value == val {
			t.Errorf("%s waiting: %+v", key, it)
		}
	}
	if !f.svc.HighRiskSecondApprover(context.Background(), mustID(t, f.tenantID)) {
		t.Error("still required during the wait")
	}
	if _, err := f.svc.SettleSecondPerson(context.Background(), time.Now().Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	v = f.view(t, f.owner)
	for key, want := range lower {
		if it := item(t, v, key); it.Value != want || it.PendingAt != nil {
			t.Errorf("%s after the wait: %+v", key, it)
		}
	}
}

func TestSecondPerson_ProofToCloseLoweringIsOwnerOnlyAndWaits(t *testing.T) {
	f := newSecondPersonFixture(t)
	ctx := context.Background()
	as := func(actor string, proof tenantdom.ProofToClose) (*tenantdom.ClosureSettings, error) {
		a := noAudit()
		a.ActorID = actor
		return f.svc.UpdateClosureSettings(ctx, f.tenantID, tenantdom.ClosureSettings{ProofToClose: proof}, a)
	}
	if _, err := as(f.admin, tenantdom.ProofEvery); err != nil {
		t.Fatal(err)
	}
	if _, err := as(f.admin, tenantdom.ProofNone); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("admin lowers: %v", err)
	}
	got, err := as(f.owner, tenantdom.ProofNone)
	if err != nil {
		t.Fatal(err)
	}
	if got.EffectiveProofToClose() != tenantdom.ProofEvery || got.PendingProofToClose != tenantdom.ProofNone || got.PendingProofAt == nil {
		t.Fatalf("after lowering %+v", got)
	}
	it := item(t, f.view(t, f.owner), "proof_to_close")
	if it.Value != "every" || it.PendingValue != "none" || !it.ReadOnly {
		t.Errorf("item %+v", it)
	}
}

func mustID(t *testing.T, s string) shared.ID {
	t.Helper()
	id, err := shared.IDFromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
