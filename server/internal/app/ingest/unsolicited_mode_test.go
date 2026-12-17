package ingest

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// policyStore returns one tenant's policy (stored or not).
type policyStore struct {
	sensorresult.Repository
	policy sensorresult.Policy
}

func (p *policyStore) GetPolicy(_ context.Context, tenantID shared.ID) (sensorresult.Policy, error) {
	out := p.policy
	out.TenantID = tenantID
	return out, nil
}

// trustGrants returns a grant of the given trust for (tenant, sensor) pairs
// it knows, ErrNotFound otherwise, or err for every read.
type trustGrants struct {
	trust map[shared.ID]sensor.TrustLevel
	err   error
}

func (g *trustGrants) Get(_ context.Context, tenantID, sensorID shared.ID) (*sensor.Grant, error) {
	if g.err != nil {
		return nil, g.err
	}
	lvl, ok := g.trust[sensorID]
	if !ok {
		return nil, shared.ErrNotFound
	}
	return &sensor.Grant{TenantID: tenantID, SensorID: sensorID, TrustLevel: lvl}, nil
}

// Results that no command stands behind (research note 549 N7): a tenant
// that never saved a mode applies its own trusted sensors' reports (warn)
// and quarantines every other sensor's; a saved mode applies as saved.
func TestUnsolicitedMode_TrustedOwnSensorsAppliedByDefault(t *testing.T) {
	ctx := context.Background()
	tenant, other := shared.NewID(), shared.NewID()
	trusted := &sensor.Sensor{ID: shared.NewID(), TenantID: &tenant}
	fresh := &sensor.Sensor{ID: shared.NewID(), TenantID: &tenant}
	foreign := &sensor.Sensor{ID: shared.NewID(), TenantID: &other}
	instance := &sensor.Sensor{ID: shared.NewID(), Scope: sensor.ScopeInstance}
	grants := &trustGrants{trust: map[shared.ID]sensor.TrustLevel{
		trusted.ID: sensor.TrustTrusted, fresh.ID: sensor.TrustNew,
		foreign.ID: sensor.TrustTrusted, instance.ID: sensor.TrustTrusted,
	}}
	svc := func(p sensorresult.Policy, g GrantReader) *Service {
		s := &Service{logger: logger.NewNop()}
		s.SetResultQuarantine(&policyStore{policy: p}, sensorresult.DefaultLimits())
		s.SetGrants(g, nil)
		return s
	}
	unsaved := sensorresult.Policy{Mode: sensorresult.DefaultMode}

	s := svc(unsaved, grants)
	cases := []struct {
		name string
		agt  *sensor.Sensor
		want sensorresult.Mode
	}{
		{"own trusted sensor", trusted, sensorresult.ModeWarn},
		{"own New sensor", fresh, sensorresult.ModeQuarantine},
		{"another tenant's sensor", foreign, sensorresult.ModeQuarantine},
		{"shared sensor", instance, sensorresult.ModeQuarantine},
		{"sensor without a grant", &sensor.Sensor{ID: shared.NewID(), TenantID: &tenant}, sensorresult.ModeQuarantine},
	}
	for _, tc := range cases {
		if got := s.unsolicitedMode(ctx, tc.agt, tenant); got != tc.want {
			t.Errorf("unsaved policy, %s: mode %s, want %s", tc.name, got, tc.want)
		}
	}

	// A grant that cannot be read, or no grant reader: not trusted.
	if got := svc(unsaved, &trustGrants{err: errors.New("db down")}).unsolicitedMode(ctx, trusted, tenant); got != sensorresult.ModeQuarantine {
		t.Errorf("unreadable grant: mode %s, want quarantine", got)
	}
	if got := svc(unsaved, nil).unsolicitedMode(ctx, trusted, tenant); got != sensorresult.ModeQuarantine {
		t.Errorf("no grant reader: mode %s, want quarantine", got)
	}

	// A saved mode applies as saved, whatever the sensor's trust.
	held := svc(sensorresult.Policy{Mode: sensorresult.ModeQuarantine, Stored: true}, grants)
	if got := held.unsolicitedMode(ctx, trusted, tenant); got != sensorresult.ModeQuarantine {
		t.Errorf("saved quarantine, trusted sensor: mode %s, want quarantine", got)
	}
	warned := svc(sensorresult.Policy{Mode: sensorresult.ModeWarn, Stored: true}, grants)
	if got := warned.unsolicitedMode(ctx, fresh, tenant); got != sensorresult.ModeWarn {
		t.Errorf("saved warn, New sensor: mode %s, want warn", got)
	}
}

func TestPolicyModeFor(t *testing.T) {
	unsaved := sensorresult.Policy{Mode: sensorresult.DefaultMode}
	if unsaved.ModeFor(true) != sensorresult.ModeWarn || unsaved.ModeFor(false) != sensorresult.ModeQuarantine {
		t.Fatal("unsaved policy: want warn for trusted, quarantine otherwise")
	}
	saved := sensorresult.Policy{Mode: sensorresult.ModeQuarantine, Stored: true}
	if saved.ModeFor(true) != sensorresult.ModeQuarantine {
		t.Fatal("saved quarantine must hold trusted sensors' reports too")
	}
}
