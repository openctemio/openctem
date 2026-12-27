package command

import (
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/proxypool"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// NetworkPathDirect is the path of a job whose sensor reaches every target
// itself. The path of a job on a proxy pool is "<targets>:<pool id>", where
// targets is what the pool carries (proxypool.AppliesPublic, AppliesAll).
const NetworkPathDirect = "direct"

// NetworkPath is how the holder of one claim of a command reaches its targets.
type NetworkPath struct {
	TenantID   shared.ID
	CommandID  shared.ID
	SensorID   shared.ID
	LeaseEpoch int
	Path       string
}

// InternalRoute is how a job with the given path reached an internal target:
// NetworkPathDirect, or the pool that carried it. It is "" when the path is
// not known. A pool for public targets does not carry internal ones, so its
// sensor reached them itself.
func InternalRoute(path string) string {
	carries, pool, ok := strings.Cut(path, ":")
	switch {
	case path == NetworkPathDirect:
		return NetworkPathDirect
	case !ok || pool == "":
		return ""
	case carries == proxypool.AppliesPublic:
		return NetworkPathDirect
	case carries == proxypool.AppliesAll:
		return pool
	}
	return ""
}
