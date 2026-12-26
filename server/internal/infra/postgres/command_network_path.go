package postgres

// The network path of a claimed job (docs/specs/proxy-pool-destination.md).

import (
	"context"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/command"
)

// RecordNetworkPaths writes the path of each claim on its command. A command
// that is no longer held by that sensor under that lease epoch keeps what it
// has. Every row is matched by its own tenant.
func (r *CommandRepository) RecordNetworkPaths(ctx context.Context, paths []command.NetworkPath) error {
	if len(paths) == 0 {
		return nil
	}
	ids, tenants, sensors := make([]string, len(paths)), make([]string, len(paths)), make([]string, len(paths))
	epochs, values := make([]int64, len(paths)), make([]string, len(paths))
	for i, p := range paths {
		ids[i], tenants[i], sensors[i] = p.CommandID.String(), p.TenantID.String(), p.SensorID.String()
		epochs[i], values[i] = int64(p.LeaseEpoch), p.Path
	}
	_, err := r.db.ExecContext(ctx, `
		UPDATE commands c
		SET network_path = p.path, network_path_epoch = p.epoch
		FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::int[], $5::text[]) AS p(id, tenant_id, sensor_id, epoch, path)
		WHERE c.id = p.id AND c.tenant_id = p.tenant_id AND c.sensor_id = p.sensor_id AND c.lease_epoch = p.epoch`,
		pq.Array(ids), pq.Array(tenants), pq.Array(sensors), pq.Array(epochs), pq.Array(values))
	if err != nil {
		return fmt.Errorf("record network paths: %w", err)
	}
	return nil
}
