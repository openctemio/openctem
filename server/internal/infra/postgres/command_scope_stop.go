package postgres

// Taking back running work an exclusion now covers
// (docs/architecture/active-probe-gate.md, "Running jobs").

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var _ command.ScopeStopStore = (*CommandRepository)(nil)

// runningUnderNewExclusionsWhere selects, across tenants, the running probing
// commands whose own tenant has an active exclusion changed since they were
// taken ($1 types, $2 after id, $3 limit). The minute covers an exclusion
// committed while the command was being claimed.
const runningUnderNewExclusionsWhere = `
		WHERE status IN ('acknowledged', 'running') AND type = ANY($1::text[]) AND id > $2::uuid
		  AND EXISTS (SELECT 1 FROM scope_exclusions e
			WHERE e.tenant_id = commands.tenant_id AND e.status = 'active'
			  AND (e.expires_at IS NULL OR e.expires_at > NOW())
			  AND GREATEST(e.created_at, e.updated_at, e.approved_at) > commands.acknowledged_at - interval '1 minute')
		ORDER BY id
		LIMIT $3`

// requeueForScopeSQL adds $6 to the stopped targets and returns the command
// to the queue.
const requeueForScopeSQL = `
		UPDATE commands
		SET status = 'pending', sensor_id = NULL, acknowledged_at = NULL, started_at = NULL,
		    lease_expires_at = NULL, window_closed_at = NULL, window_policy_ids = NULL, window_hold = NULL,
		    requeue_count = requeue_count + 1,
		    scheduled_at = $5,
		    expires_at = CASE WHEN expires_at IS NOT NULL
				THEN expires_at + GREATEST(interval '0', $5::timestamptz - NOW()) ELSE expires_at END,
		    payload = CASE WHEN jsonb_array_length($6::jsonb) = 0 THEN payload ELSE
				jsonb_set(payload, '{` + command.PayloadKeyScopeStopped + `}', (
					SELECT jsonb_agg(DISTINCT t)
					FROM jsonb_array_elements(COALESCE(payload->'` + command.PayloadKeyScopeStopped + `', '[]'::jsonb) || $6::jsonb) AS t
				)) END,
		    error_message = $7
		WHERE id = $1 AND tenant_id = $2 AND status IN ('acknowledged', 'running')
		  AND sensor_id IS NOT DISTINCT FROM $3::uuid AND lease_epoch = $4`

// RunningUnderNewExclusions lists running probing commands whose tenant has a
// newer exclusion.
func (r *CommandRepository) RunningUnderNewExclusions(ctx context.Context, afterID shared.ID, limit int) ([]*command.RunningCommand, error) {
	rows, err := r.db.QueryContext(ctx, r.selectQuery()+runningUnderNewExclusionsWhere,
		probingTypes, afterID.String(), limit)
	if err != nil {
		return nil, fmt.Errorf("list commands under new exclusions: %w", err)
	}
	defer rows.Close()
	var out []*command.RunningCommand
	for rows.Next() {
		c, err := r.scanCommandFromRows(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &command.RunningCommand{Command: c, SensorID: c.SensorID, LeaseEpoch: c.LeaseEpoch})
	}
	return out, rows.Err()
}

// RequeueForScope returns a running command to pending. Its holder finds it
// in its heartbeat cancel list and its later reports fail the lease fence.
func (r *CommandRepository) RequeueForScope(ctx context.Context, rc *command.RunningCommand, stopped []string, until time.Time) (bool, error) {
	cmd := rc.Command
	if stopped == nil {
		stopped = []string{}
	}
	raw, err := json.Marshal(stopped)
	if err != nil {
		return false, fmt.Errorf("requeue command: %w", err)
	}
	res, err := r.db.ExecContext(ctx, requeueForScopeSQL,
		cmd.ID.String(), cmd.TenantID.String(), nullIDString(rc.SensorID), rc.LeaseEpoch,
		until.UTC(), raw, command.ScopeStoppedMessage)
	if err != nil {
		return false, fmt.Errorf("requeue command: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return false, nil
	}
	r.changedTenant(cmd.TenantID)
	return true, nil
}
