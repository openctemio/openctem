package command

import (
	"context"
	"errors"
	"testing"
	"time"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/proxypool"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type fakeSensors map[shared.ID]*sensordom.Sensor

func (f fakeSensors) GetByTenantAndID(_ context.Context, _, id shared.ID) (*sensordom.Sensor, error) {
	if s, ok := f[id]; ok {
		return s, nil
	}
	return nil, shared.ErrNotFound
}

type fakeEgress struct {
	tenant shared.ID
	pool   string
	name   string
}

func (f fakeEgress) JobEgress(context.Context, shared.ID, shared.ID) (*proxypool.JobEgress, error) {
	return &proxypool.JobEgress{Mode: proxypool.ModePool, PoolID: f.pool}, nil
}

// PoolName never names another tenant's pool.
func (f fakeEgress) PoolName(_ context.Context, tenantID shared.ID, poolID string) string {
	if tenantID != f.tenant || poolID != f.pool {
		return ""
	}
	return f.name
}

func TestEgressHoldsExplainThemselves(t *testing.T) {
	tenant, other := shared.NewID(), shared.NewID()
	withCaps := func(caps ...string) *sensordom.Sensor {
		return &sensordom.Sensor{Name: "edge-1", Reported: sensordom.CapabilityReport{Capabilities: caps}}
	}
	old, valid, full := shared.NewID(), shared.NewID(), shared.NewID()
	svc := &Service{
		sensors: fakeSensors{
			old:   withCaps(),
			valid: withCaps(sensordom.CapabilityEgressUpstream, sensordom.CapabilityNetConfined),
			full: withCaps(sensordom.CapabilityEgressUpstream, sensordom.CapabilityNetConfined,
				sensordom.CapabilityEgressValidate),
		},
		egress: fakeEgress{tenant: tenant, pool: "pool-1", name: "EU exit"},
	}
	scan := &commanddom.Command{Type: commanddom.CommandTypeScan}
	validate := &commanddom.Command{Type: commanddom.CommandTypeValidate}
	cases := []struct {
		name   string
		sensor shared.ID
		cmd    *commanddom.Command
		want   string
	}{
		{"no proxy support holds scans", old, scan, commanddom.PlacementEgressUnsupported},
		{"no proxy support holds validate", old, validate, commanddom.PlacementEgressValidateUnsupported},
		{"proxy-capable sensor, no validate support", valid, validate, commanddom.PlacementEgressValidateUnsupported},
		{"proxy-capable sensor runs scans", valid, scan, ""},
		{"full support runs validate", full, validate, ""},
	}
	for _, c := range cases {
		d, err := svc.egressFor(context.Background(), tenant, c.sensor.String(), []*commanddom.Command{c.cmd})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := d.holdReason(c.cmd.Type); got != c.want {
			t.Errorf("%s: reason = %q, want %q", c.name, got, c.want)
		}
		if c.want != "" {
			w := svc.egressWait(context.Background(), tenant, d)
			if w == nil || w.PoolID != "pool-1" || w.PoolName != "EU exit" {
				t.Errorf("%s: pool = %+v", c.name, w)
			}
			// The name is read tenant-scoped: another tenant gets none.
			if w := svc.egressWait(context.Background(), other, d); w == nil || w.PoolName != "" {
				t.Errorf("%s: another tenant's read named the pool: %+v", c.name, w)
			}
		}
	}
	// A command that never reaches targets is not held.
	if d := (egressDecision{blocked: true, validateBlocked: true}); d.holdReason(commanddom.CommandTypeCollect) != "" {
		t.Errorf("a non-job command has a hold reason")
	}
}

// A host direct-only sensor that needs a pool is held for its own reason,
// scans and validate alike: upgrading the sensor does not help.
func TestEgressDecision_HostDirectHoldReason(t *testing.T) {
	d := egressDecision{blocked: true, validateBlocked: true, hostDirect: true}
	for _, typ := range []commanddom.CommandType{commanddom.CommandTypeScan, commanddom.CommandTypeValidate} {
		if got := d.holdReason(typ); got != commanddom.PlacementEgressHostDirect {
			t.Errorf("%s: reason = %q, want %q", typ, got, commanddom.PlacementEgressHostDirect)
		}
	}
	if got := d.holdReason(commanddom.CommandTypeCollect); got != "" {
		t.Errorf("a non-job command has a hold reason: %q", got)
	}
}

type quarantinedEgress struct {
	fakeEgress
	until time.Time
}

func (f quarantinedEgress) JobEgress(context.Context, shared.ID, shared.ID) (*proxypool.JobEgress, error) {
	u := f.until
	return &proxypool.JobEgress{Mode: proxypool.ModePool, PoolID: f.pool, Endpoints: []proxypool.JobEndpoint{},
		AllQuarantined: true, ResumesAt: &u}, nil
}

// Every proxy of the pool quarantined: scan, retest and validate jobs wait
// with their own reason and the time the first proxy comes back, instead
// of going out with an empty list the sensor fails; a claim by id is
// refused, never sent direct. A sensor that cannot honor pools keeps the
// more basic reason.
func TestEgressHoldsWhileEveryProxyIsQuarantined(t *testing.T) {
	tenant := shared.NewID()
	capable, old := shared.NewID(), shared.NewID()
	until := time.Now().Add(20 * time.Minute)
	svc := &Service{
		sensors: fakeSensors{
			capable: {Name: "edge-1", Reported: sensordom.CapabilityReport{Capabilities: []string{
				sensordom.CapabilityEgressUpstream, sensordom.CapabilityNetConfined, sensordom.CapabilityEgressValidate}}},
			old: {Name: "edge-0"},
		},
		egress: quarantinedEgress{fakeEgress: fakeEgress{tenant: tenant, pool: "pool-1", name: "EU exit"}, until: until},
	}
	for _, typ := range []commanddom.CommandType{commanddom.CommandTypeScan, commanddom.CommandTypeRetest, commanddom.CommandTypeValidate} {
		cmd := &commanddom.Command{Type: typ, TenantID: tenant}
		d, err := svc.egressFor(context.Background(), tenant, capable.String(), []*commanddom.Command{cmd})
		if err != nil {
			t.Fatal(err)
		}
		if got := d.holdReason(typ); got != commanddom.PlacementEgressPoolQuarantined {
			t.Fatalf("%s: reason %q", typ, got)
		}
		if left := d.withoutEgressJobs([]*commanddom.Command{cmd}); len(left) != 0 {
			t.Fatalf("%s: delivered while every proxy is quarantined", typ)
		}
		w := svc.egressWait(context.Background(), tenant, d)
		if w == nil || w.PoolName != "EU exit" || w.ResumesAt == nil || !w.ResumesAt.Equal(until) {
			t.Fatalf("%s: wait %+v", typ, w)
		}
		if _, err := svc.egressOne(context.Background(), capable.String(), cmd); !errors.Is(err, ErrEgressPoolQuarantined) {
			t.Fatalf("%s: claim by id: %v", typ, err)
		}
	}
	// Other commands are not held.
	other := &commanddom.Command{Type: commanddom.CommandTypeProxyTest, TenantID: tenant}
	d, _ := svc.egressFor(context.Background(), tenant, capable.String(), []*commanddom.Command{
		{Type: commanddom.CommandTypeScan}, other})
	if d.holdReason(other.Type) != "" {
		t.Fatal("a proxy test was held")
	}
	d, err := svc.egressFor(context.Background(), tenant, old.String(), []*commanddom.Command{{Type: commanddom.CommandTypeScan}})
	if err != nil || d.holdReason(commanddom.CommandTypeScan) != commanddom.PlacementEgressUnsupported {
		t.Fatalf("unsupported sensor: %q %v", d.holdReason(commanddom.CommandTypeScan), err)
	}
}
