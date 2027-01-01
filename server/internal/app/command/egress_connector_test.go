package command

import (
	"context"
	"testing"

	commanddom "github.com/openctemio/openctem/server/pkg/domain/command"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// A connector job carries the organization's Tenable.sc keys to the address
// the organization entered. An organization's proxy pool is never put on it:
// the pool would see, and could redirect, that traffic.
func TestEgress_ConnectorJobsTakeNoProxyPool(t *testing.T) {
	tenant, sensor := shared.NewID(), shared.NewID()
	svc := &Service{
		sensors: fakeSensors{sensor: &sensordom.Sensor{Name: "connector", Reported: sensordom.CapabilityReport{
			Capabilities: []string{sensordom.CapabilityEgressUpstream, sensordom.CapabilityNetConfined,
				sensordom.CapabilityEgressValidate},
		}}},
		egress: fakeEgress{tenant: tenant, pool: "pool-1", name: "EU exit"},
	}
	const payload = `{"endpoint":{"url":"https://sc.corp.example"}}`
	for _, typ := range []commanddom.CommandType{commanddom.CommandTypeConnectorSync, commanddom.CommandTypeConnectorScan} {
		cmd := &commanddom.Command{TenantID: tenant, Type: typ, Payload: []byte(payload)}
		d, err := svc.egressFor(context.Background(), tenant, sensor.String(), []*commanddom.Command{cmd})
		if err != nil {
			t.Fatal(err)
		}
		listed, err := d.stamp([]*commanddom.Command{cmd})
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := svc.egressOne(context.Background(), sensor.String(), cmd)
		if err != nil {
			t.Fatal(err)
		}
		// A scan job beside it is stamped; the connector job stays as it was.
		both := []*commanddom.Command{{TenantID: tenant, Type: commanddom.CommandTypeScan, Payload: []byte(payload)}, cmd}
		withScan, err := svc.egressFor(context.Background(), tenant, sensor.String(), both)
		if err != nil {
			t.Fatal(err)
		}
		if both, err = withScan.stamp(both); err != nil {
			t.Fatal(err)
		}
		for _, got := range []*commanddom.Command{listed[0], claimed, both[1]} {
			if got == nil || string(got.Payload) != payload {
				t.Fatalf("%s: payload = %v, want it unchanged", typ, got)
			}
		}
		if string(both[0].Payload) == payload {
			t.Fatalf("%s: the scan job beside it took no pool, so this proves nothing", typ)
		}
	}
}
