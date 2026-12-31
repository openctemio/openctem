package feedrelay

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func (f *fixture) save(t *testing.T, mode string, sns ...*sensor.Sensor) ([]string, error) {
	t.Helper()
	ctx := context.Background()
	st, err := f.svc.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw := []string{}
	for _, sn := range sns {
		raw = append(raw, sn.ID.String())
	}
	out, err := f.svc.Update(ctx, superAdmin(t), mode, raw, st.Version, "", "")
	return out.SensorIDs, err
}

// A designated relay that was retired or deleted leaves the list on the next
// save instead of making every save fail.
func TestSaveDropsARelayThatIsGone(t *testing.T) {
	for name, remove := range map[string]func(*fixture){
		"retired": func(f *fixture) { f.relay.Status = sensor.SensorStatusRevoked },
		"deleted": func(f *fixture) { delete(f.sensors, f.relay.ID) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.designate(t, f.relay.ID, f.shared2.ID)
			remove(f)
			// The console still holds the old list.
			got, err := f.save(t, ModeRelay, f.relay, f.shared2)
			if err != nil || !slices.Equal(got, []string{f.shared2.ID.String()}) {
				t.Fatalf("save: %v %v", got, err)
			}
		})
	}
	t.Run("the only relay", func(t *testing.T) {
		f := newFixture(t)
		f.designate(t, f.relay.ID)
		f.relay.Status = sensor.SensorStatusRevoked
		if _, err := f.save(t, ModeRelay, f.relay); !errors.Is(err, ErrInvalid) {
			t.Fatalf("relay mode with no relay left: %v", err)
		}
		if got, err := f.save(t, ModeDirect, f.relay); err != nil || len(got) != 0 {
			t.Fatalf("direct: %v %v", got, err)
		}
	})
}

// A designated relay that only cannot serve now (disabled) stays ticked; a
// sensor that may not relay still cannot be added.
func TestSaveKeepsADisabledRelayAndAddsOnlyEligibleOnes(t *testing.T) {
	f := newFixture(t)
	f.designate(t, f.relay.ID)
	f.relay.Status = sensor.SensorStatusDisabled
	got, err := f.save(t, ModeRelay, f.relay, f.shared2)
	if err != nil || len(got) != 2 {
		t.Fatalf("save with a disabled relay: %v %v", got, err)
	}
	f.shared3.Status = sensor.SensorStatusRevoked
	for name, sn := range map[string]*sensor.Sensor{"retired": f.shared3, "organization": f.org, "no capability": f.noCap,
		"unknown": {ID: shared.NewID()}} {
		if _, err := f.save(t, ModeRelay, f.shared2, sn); !errors.Is(err, ErrInvalid) {
			t.Errorf("adding a %s sensor: %v", name, err)
		}
	}
}

// A retired relay does not hold a place a new relay token needs.
func TestRetiredRelayDoesNotCountAgainstTheLimit(t *testing.T) {
	f := newFixture(t)
	f.designate(t, f.relay.ID, f.shared2.ID, f.shared3.ID)
	f.relay.Status = sensor.SensorStatusRevoked
	fresh := platformSensor(t, Capability)
	f.enroll(f.relayToken(t, "replacement"), fresh)
	svc := f.reconcileFresh(t)
	st, err := svc.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(st.SensorIDs, fresh.ID.String()) || slices.Contains(st.SensorIDs, f.relay.ID.String()) || len(st.OverLimit) != 0 {
		t.Fatalf("designated %v over limit %v", st.SensorIDs, st.OverLimit)
	}
}
