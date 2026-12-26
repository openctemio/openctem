package command

import "github.com/openctemio/openctem/server/pkg/domain/shared"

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
