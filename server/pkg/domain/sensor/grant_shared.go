package sensor

import (
	"context"
	"slices"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// CapabilitySharedIsolation is what a shared sensor reports once it runs
// every job under the shared isolation profile (command.CapabilitySharedIsolation).
const CapabilitySharedIsolation = "shared.isolation@1"

// SharedGrantReader reads the capabilities the grant of a shared sensor
// allows: nil means the grant does not restrict them.
type SharedGrantReader interface {
	SharedGrantCapabilities(ctx context.Context, sensorID shared.ID) ([]string, error)
}

// grantExemptFeatures are what a sensor reports about how it runs, which the
// platform requires or reads before it hands out work. They give a sensor no
// work of their own, so a capability grant does not remove them.
var grantExemptFeatures = []string{
	CapabilitySharedIsolation, CapabilityScopeLimits, CapabilityNetConfined, CapabilityIsolationStrong,
	CapabilityEgressUpstream, CapabilityEgressValidate, CapabilityEgressHostDirect,
	CapabilityHTTPIdentity, CapabilityHTTPIdentityRequired, CapabilityRuleSources,
}

// GrantKeepsCapability reports whether a sensor whose grant allows bound (nil:
// no limit) keeps capability in its list. Every reader that gives a shared
// sensor work or data by a capability asks this, so a narrowed grant counts at
// once.
func GrantKeepsCapability(bound []string, capability string) bool {
	return bound == nil || slices.Contains(bound, capability) || slices.Contains(grantExemptFeatures, capability)
}
