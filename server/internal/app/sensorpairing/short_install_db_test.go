package sensorpairing_test

import (
	"context"
	"net"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/sensorpairing"
	"github.com/openctemio/openctem/server/pkg/sensorproto/pairing"
)

// The review says when the host runs a release the platform no longer
// supports; a supported one and an unknown product say nothing.
func TestPairingView_OldSensorVersion_DB(t *testing.T) {
	f := newFixture(t)
	f.svc.SetMinSensorVersion(func(product string) string {
		if product == "openctemio-sensor" {
			return "v0.36.0"
		}
		return ""
	})
	admin := f.org("Acme")
	for _, c := range []struct{ product, version, want string }{
		{"openctemio-sensor", "v0.35.9", "v0.36.0"},
		{"openctemio-sensor", "v0.36.0", ""},
		{"openctemio-sensor", "0.36.1", ""},
		{"openctemio-sensor", "", ""},
		{"their-own-sensor", "v0.0.1", ""},
	} {
		s := newSensor(1)
		resp, err := f.svc.Start(context.Background(), sensorpairing.StartInput{
			Request: pairing.StartRequest{Protocol: pairing.Version, PublicKey: pairing.Encode(s.pub()), Commitment: pairing.Encode(s.commitment),
				Organization: slugOf(admin), Host: pairing.HostFacts{Hostname: "scan01", Product: c.product, SensorVersion: c.version}},
			PublicKey: s.pub(), SourceIP: net.ParseIP("203.0.113.9"),
		})
		if err != nil {
			t.Fatal(err)
		}
		s.resp = resp
		f.reveal(s)
		v, err := f.svc.Lookup(context.Background(), admin, resp.UserCode)
		if err != nil {
			t.Fatal(err)
		}
		if v.MinSensorVersion != c.want {
			t.Errorf("%s %q: min_sensor_version %q, want %q", c.product, c.version, v.MinSensorVersion, c.want)
		}
	}
}
