package bundledconnector

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

type retired struct{ tenant, sensor shared.ID }

type fakeRetirer struct {
	calls []retired
	err   error
}

func (f *fakeRetirer) RetireConnector(_ context.Context, tenantID, sensorID, _ shared.ID) error {
	f.calls = append(f.calls, retired{tenantID, sensorID})
	return f.err
}

func (r *rig) chosen(t *testing.T) Chosen {
	t.Helper()
	c, err := r.svc.Chosen(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// SECURITY: naming another organization closes the gate for the previous one
// at once and retires its connector.
func TestChoose_AnotherOrganization(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	ret := &fakeRetirer{}
	r.svc.SetRetirer(ret)
	r.running(t)
	other, admin := shared.NewID(), shared.NewID()
	r.orgs.add(other, "Org B")

	change, err := r.svc.Choose(ctx, &other, r.chosen(t).Version, admin)
	if err != nil {
		t.Fatal(err)
	}
	if change.Previous == nil || !change.Previous.Equals(r.tenant) || change.Next == nil || !change.Next.Equals(other) {
		t.Fatalf("change %+v", change)
	}
	if len(ret.calls) != 1 || ret.calls[0] != (retired{r.tenant, r.sensor.ID}) {
		t.Fatalf("retired %+v", ret.calls)
	}
	r.closed(t, r.tenant, ReasonNotOffered)
	if r.svc.IsBundled(ctx, other, r.sensor.ID) {
		t.Fatal("the previous connector serves the new organization")
	}
	if got := r.reason(t, other); got != ReasonNotInstalled {
		t.Fatalf("named, before its connector: %q", got)
	}
	if c := r.chosen(t); c.State != StateWaiting || c.Organization == nil || c.Organization.Name != "Org B" {
		t.Fatalf("state %+v", c)
	}
	// The installer may now record a token for the named organization only.
	if err := RegisterToken(ctx, r.settings, r.tenant, shared.NewID(), time.Now().Add(time.Hour)); !errors.Is(err, ErrNotNamed) {
		t.Fatalf("token for the previous organization: %v", err)
	}
	if err := RegisterToken(ctx, r.settings, other, shared.NewID(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := r.reason(t, other); got != ReasonNotEnrolled {
		t.Fatalf("named, token recorded: %q", got)
	}
}

// SECURITY: an organization a person removed is not named again by the
// installer, even when it is the only one.
func TestChoose_Remove(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	ret := &fakeRetirer{err: errors.New("revocation failed")}
	r.svc.SetRetirer(ret)
	r.running(t)
	change, err := r.svc.Choose(ctx, nil, r.chosen(t).Version, shared.NewID())
	if err != nil {
		t.Fatal(err)
	}
	if change.RetireError == nil {
		t.Fatal("a connector that was not retired is not reported")
	}
	r.closed(t, r.tenant, ReasonNotOffered)
	if err := RegisterToken(ctx, r.settings, r.tenant, shared.NewID(), time.Now().Add(time.Hour)); !errors.Is(err, ErrNotNamed) {
		t.Fatalf("the installer named a removed organization again: %v", err)
	}
	if c := r.chosen(t); c.State != StatePreviouslyUsed || c.Organization != nil || c.Previous == nil || !c.Previous.ID.Equals(r.tenant) {
		t.Fatalf("state %+v", c)
	}
}

// SECURITY: only an existing, active organization is named, and a stale
// page changes nothing.
func TestChoose_Refused(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	r.running(t)
	version := r.chosen(t).Version
	unknown, suspended := shared.NewID(), shared.NewID()
	r.orgs.rows[suspended] = tenant.OrganizationState{Name: "Org C", Status: "suspended"}
	for _, id := range []shared.ID{unknown, suspended} {
		if _, err := r.svc.Choose(ctx, &id, version, shared.NewID()); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("named %s: %v", id, err)
		}
	}
	if _, err := r.svc.Choose(ctx, nil, version-1, shared.NewID()); !errors.Is(err, platformsetting.ErrVersionConflict) {
		t.Fatalf("stale version: %v", err)
	}
	if !r.svc.IsBundled(ctx, r.tenant, r.sensor.ID) {
		t.Fatal("a refused change closed the gate")
	}
}

// SECURITY: after an upgrade an organization can have only "used" the
// connector: not named, its connector still recorded. Dropping that record
// retires the connector; naming the same organization again keeps it.
func TestChoose_PreviouslyUsedConnector(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name        string
		same, other bool
	}{{name: "another organization", other: true}, {name: "none"}, {name: "the same again", same: true}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			ret := &fakeRetirer{}
			r.svc.SetRetirer(ret)
			r.running(t)
			store := consolesetting.NewStore[Setting](r.settings, SettingKey)
			cur, meta, err := store.Fresh(ctx)
			if err != nil {
				t.Fatal(err)
			}
			cur.Named, cur.NamedBy, cur.NamedAt = false, "", nil
			if _, err := store.Put(ctx, cur, meta.Version, shared.ID{}); err != nil {
				t.Fatal(err)
			}
			var org *shared.ID
			switch {
			case tc.same:
				org = &r.tenant
			case tc.other:
				id := shared.NewID()
				r.orgs.add(id, "Org B")
				org = &id
			}

			change, err := r.svc.Choose(ctx, org, r.chosen(t).Version, shared.NewID())
			if err != nil {
				t.Fatal(err)
			}
			if tc.same {
				if len(ret.calls) != 0 || change.Sensor != nil {
					t.Fatalf("its own connector was retired: %+v %+v", ret.calls, change)
				}
				if !r.svc.IsBundled(ctx, r.tenant, r.sensor.ID) {
					t.Fatal("named again, its connector was forgotten")
				}
				return
			}
			if len(ret.calls) != 1 || ret.calls[0] != (retired{r.tenant, r.sensor.ID}) {
				t.Fatalf("retired %+v", ret.calls)
			}
			if change.Previous == nil || !change.Previous.Equals(r.tenant) || change.Sensor == nil {
				t.Fatalf("change %+v", change)
			}
		})
	}
}

// The states the administrator sees.
func TestChosen_States(t *testing.T) {
	r := newRig(t)
	want := func(state string) {
		t.Helper()
		if got := r.chosen(t).State; got != state {
			t.Fatalf("state %q, want %q", got, state)
		}
	}
	want(StateNotInstalled)
	r.install(t)
	want(StateWaiting)
	r.enroll()
	want(StateRunning)
	r.sensor.Status = "disabled"
	want(StateLostConnection)
	r.orgs.rows[r.tenant] = tenant.OrganizationState{Name: "Org A", Status: "suspended"}
	want(StateOrganizationSuspended)
	delete(r.orgs.rows, r.tenant)
	want(StateOrganizationDeleted)
}

// The choice is stored before any connector exists, and the installer's next
// run records its token for that organization without changing who chose it.
func TestChoose_BeforeTheConnector(t *testing.T) {
	ctx := context.Background()
	r := newRig(t)
	admin := shared.NewID()
	c := r.chosen(t)
	if c.State != StateNotInstalled || c.Version != 0 {
		t.Fatalf("before: %+v", c)
	}
	if _, err := r.svc.Choose(ctx, &r.tenant, c.Version, admin); err != nil {
		t.Fatal(err)
	}
	if err := RegisterToken(ctx, r.settings, r.tenant, shared.NewID(), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	set, _, err := consolesetting.NewStore[Setting](r.settings, SettingKey).Fresh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !set.Named || set.TenantID != r.tenant.String() || set.NamedBy != admin.String() || set.TokenID == "" {
		t.Fatalf("stored %+v", set)
	}
}
