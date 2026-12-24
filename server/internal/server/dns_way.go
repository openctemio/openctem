package server

import (
	"context"

	"github.com/openctemio/contract/dnsposture"

	easmdnsapp "github.com/openctemio/openctem/server/internal/app/easmdns"
)

// dnsWay reports whether the platform's DNS checks ask through a platform
// sensor. Everything that asks DNS for them reads it here: the DNS checks,
// look-alikes and the check of names a scan left out. Always directly for now
// (docs/specs/easm-dns-posture-server.md).
func (s *Services) dnsWay(context.Context) (bool, error) { return false, nil }

// dnsCollector collects over dns, or through a platform sensor when dnsWay
// says so. Without the scope exclusions no name server is asked directly, and
// no lame delegation is found.
func (s *Services) dnsCollector(dns dnsposture.Asker) easmdnsapp.Collector {
	return easmdnsapp.Routed{Way: s.dnsWay, Direct: easmdnsapp.Direct{DNS: dns, Exclusions: s.Scope}, Sensor: easmdnsapp.ThroughSensor{Jobs: s.LookupJobs}}
}
