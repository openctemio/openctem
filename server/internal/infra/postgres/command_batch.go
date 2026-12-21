package postgres

// The commands of one trigger are stored in one transaction
// (docs/architecture/job-dispatch.md, "Creating a run's jobs"): a single
// scan's step run and every job, or every chunk of one workflow step and the
// step's queued state. Multi-row INSERTs of at most commandBatchRows rows
// keep the round trips few; a failure rolls everything back, so no run is
// left with part of its jobs. Sensors are woken only after the commit.

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/scanrun"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// commandInsertColumns are the columns a new command row is written with,
// in the order of commandInsertArgs.
const commandInsertColumns = `id, tenant_id, sensor_id, type, priority, payload,
			status, error_message,
			created_at, expires_at, acknowledged_at, started_at, completed_at,
			result, scheduled_at, schedule_id, scan_run_step_id,
			is_platform_job,
			auth_token_hash, auth_token_prefix, auth_token_expires_at,
			queue_priority, queued_at, dispatch_attempts, scan_zone_id,
			host_keys, dispatch_gate, instance_scan_zone_id`

// commandInsertColumnCount is the number of commandInsertColumns.
const commandInsertColumnCount = 28

// commandBatchRows caps the rows of one INSERT: 500 × 28 = 14,000 bind
// parameters, well under PostgreSQL's 65,535.
const commandBatchRows = 500

// commandInsertArgs are a command's values for commandInsertColumns. The
// tenant is passed separately: a batch writes the caller's tenant.
func commandInsertArgs(cmd *command.Command, tenantID shared.ID) []any {
	return []any{
		cmd.ID.String(),
		tenantID.String(),
		nullIDString(cmd.SensorID),
		string(cmd.Type),
		string(cmd.Priority),
		cmd.Payload,
		string(cmd.Status),
		cmd.ErrorMessage,
		cmd.CreatedAt,
		nullTime(cmd.ExpiresAt),
		nullTime(cmd.AcknowledgedAt),
		nullTime(cmd.StartedAt),
		nullTime(cmd.CompletedAt),
		nullJSON(cmd.Result),
		nullTime(cmd.ScheduledAt),
		nullIDString(cmd.ScheduleID),
		nullIDString(cmd.StepRunID),
		cmd.IsPlatformJob,
		nullString(cmd.AuthTokenHash),
		nullString(cmd.AuthTokenPrefix),
		nullTime(cmd.AuthTokenExpiresAt),
		cmd.QueuePriority,
		nullTime(cmd.QueuedAt),
		cmd.DispatchAttempts,
		nullIDString(cmd.ScanZoneID),
		hostKeysArg(cmd.HostKeys),
		dispatchGateArg(cmd.DispatchGate),
		nullIDString(cmd.InstanceScanZoneID),
	}
}

// placeholderRow is "$first, ..., $first+n-1".
func placeholderRow(first, n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteByte('$')
		b.WriteString(strconv.Itoa(first + i))
	}
	return b.String()
}

// commandBatchInsertSQL is the INSERT of n command rows.
func commandBatchInsertSQL(n int) string {
	var b strings.Builder
	b.WriteString("INSERT INTO commands (")
	b.WriteString(commandInsertColumns)
	b.WriteString(") VALUES ")
	for i := range n {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteByte('(')
		b.WriteString(placeholderRow(i*commandInsertColumnCount+1, commandInsertColumnCount))
		b.WriteByte(')')
	}
	return b.String()
}

var _ command.BatchCreator = (*CommandRepository)(nil)

// CreateBatch stores the commands of one trigger, and the step run they
// report to, in one transaction (command.Batch). Every command passes the
// create guard and gets its host keys first, as in Create; a guard that
// recorded something is given it back when the batch is not stored.
func (r *CommandRepository) CreateBatch(ctx context.Context, b command.Batch) error {
	if err := b.Validate(); err != nil {
		return err
	}
	if len(b.Commands) == 0 && b.NewStepRun == nil && b.QueuedStepRun == nil {
		return nil
	}
	accepted := make([]*command.Command, 0, len(b.Commands))
	release := func() {
		for _, c := range accepted {
			r.releaseGuard(ctx, c)
		}
	}
	for _, cmd := range b.Commands {
		if err := r.guardCreate(ctx, cmd); err != nil {
			release()
			return err
		}
		accepted = append(accepted, cmd)
		if err := command.AssignHostKeys(cmd); err != nil {
			release()
			return err
		}
	}

	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if b.NewStepRun != nil {
			// command_id references commands: the new step run is
			// linked once its commands exist, below.
			unlinked := *b.NewStepRun
			unlinked.CommandID = nil
			if err := insertStepRunTx(ctx, tx, b.TenantID, &unlinked); err != nil {
				return err
			}
		}
		if err := requireTenantStepRunsTx(ctx, tx, b.TenantID, b.StepRunIDs()); err != nil {
			return err
		}
		for start := 0; start < len(b.Commands); start += commandBatchRows {
			chunk := b.Commands[start:min(start+commandBatchRows, len(b.Commands))]
			args := make([]any, 0, len(chunk)*commandInsertColumnCount)
			for _, c := range chunk {
				args = append(args, commandInsertArgs(c, b.TenantID)...)
			}
			if _, err := tx.ExecContext(ctx, commandBatchInsertSQL(len(chunk)), args...); err != nil {
				if isUniqueViolation(err) {
					return shared.NewDomainError("ALREADY_EXISTS", "command already exists", shared.ErrAlreadyExists)
				}
				return fmt.Errorf("failed to create commands: %w", err)
			}
		}
		if b.NewStepRun != nil && b.NewStepRun.CommandID != nil {
			if err := updateStepRunTx(ctx, tx, b.TenantID, b.NewStepRun); err != nil {
				return err
			}
		}
		if b.QueuedStepRun != nil {
			return updateStepRunTx(ctx, tx, b.TenantID, b.QueuedStepRun)
		}
		return nil
	})
	if err != nil {
		release()
		return err
	}
	r.changedBatch(b.Commands)
	return nil
}

// changedBatch wakes each sensor or tenant with new pending work once,
// after the commit.
func (r *CommandRepository) changedBatch(cmds []*command.Command) {
	if r.notify == nil {
		return
	}
	seen := make(map[[2]string]bool)
	for _, c := range cmds {
		if c.Status != command.CommandStatusPending {
			continue
		}
		k := [2]string{c.TenantID.String(), idOrEmpty(c.SensorID)}
		if !seen[k] {
			seen[k] = true
			r.notify.Wake(k[0], k[1])
		}
	}
}

// requireTenantStepRunsTx refuses step runs that are not the tenant's: a
// command may report only to a step of its own tenant's run.
func requireTenantStepRunsTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, ids []shared.ID) error {
	if len(ids) == 0 {
		return nil
	}
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = id.String()
	}
	var n int
	err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM scan_run_steps s
		JOIN scan_runs r ON r.id = s.scan_run_id
		WHERE s.id = ANY($1::uuid[]) AND r.tenant_id = $2`,
		pq.Array(strs), tenantID.String()).Scan(&n)
	if err != nil {
		return fmt.Errorf("failed to check step runs: %w", err)
	}
	if n != len(ids) {
		return fmt.Errorf("command batch: step run: %w", shared.ErrNotFound)
	}
	return nil
}

// stepRunInsertSQL creates a step run (stepRunInsertArgs).
const stepRunInsertSQL = `
		INSERT INTO scan_run_steps (
			id, scan_run_id, step_id, step_key, step_order, status,
			sensor_id, command_id, condition_evaluated, condition_result, skip_reason,
			findings_count, output, attempt, max_attempts,
			queued_at, started_at, completed_at, error_message, error_code, created_at,
			step_name, tool, capability
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)
	`

func stepRunInsertArgs(sr *scanrun.StepRun) ([]any, error) {
	output, err := json.Marshal(sr.Output)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal output: %w", err)
	}
	return []any{
		sr.ID.String(),
		sr.ScanRunID.String(),
		stepRunStepID(sr.StepID),
		sr.StepKey,
		sr.StepOrder,
		string(sr.Status),
		nullID(sr.SensorID),
		nullID(sr.CommandID),
		sr.ConditionEvaluated,
		sr.ConditionResult,
		sr.SkipReason,
		sr.FindingsCount,
		output,
		sr.Attempt,
		sr.MaxAttempts,
		nullTime(sr.QueuedAt),
		nullTime(sr.StartedAt),
		nullTime(sr.CompletedAt),
		sr.ErrorMessage,
		sr.ErrorCode,
		sr.CreatedAt,
		nullString(sr.StepName),
		nullString(sr.Tool),
		nullString(sr.Capability),
	}, nil
}

// stepRunUpdateSQL writes a step run that has not finished
// (stepRunUpdateArgs); a finished one is left as it is.
const stepRunUpdateSQL = `
		UPDATE scan_run_steps
		SET status = $2, sensor_id = $3, command_id = $4,
		    condition_evaluated = $5, condition_result = $6, skip_reason = $7,
		    findings_count = $8, output = $9, attempt = $10,
		    queued_at = $11, started_at = $12, completed_at = $13,
		    error_message = $14, error_code = $15,
		    tool = COALESCE(NULLIF($16, ''), tool),
		    capability = COALESCE(NULLIF($17, ''), capability)
		WHERE id = $1
		  AND status NOT IN ` + terminalStepRunStatusesSQL

func stepRunUpdateArgs(sr *scanrun.StepRun) ([]any, error) {
	output, err := json.Marshal(sr.Output)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal output: %w", err)
	}
	return []any{
		sr.ID.String(),
		string(sr.Status),
		nullID(sr.SensorID),
		nullID(sr.CommandID),
		sr.ConditionEvaluated,
		sr.ConditionResult,
		sr.SkipReason,
		sr.FindingsCount,
		output,
		sr.Attempt,
		nullTime(sr.QueuedAt),
		nullTime(sr.StartedAt),
		nullTime(sr.CompletedAt),
		sr.ErrorMessage,
		sr.ErrorCode,
		sr.Tool,
		sr.Capability,
	}, nil
}

// insertStepRunTx creates a step run of one of the tenant's runs.
func insertStepRunTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, sr *scanrun.StepRun) error {
	var ok bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM scan_runs WHERE id = $1 AND tenant_id = $2)`,
		sr.ScanRunID.String(), tenantID.String()).Scan(&ok); err != nil {
		return fmt.Errorf("failed to check scan run: %w", err)
	}
	if !ok {
		return fmt.Errorf("command batch: scan run: %w", shared.ErrNotFound)
	}
	args, err := stepRunInsertArgs(sr)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, stepRunInsertSQL, args...); err != nil {
		return fmt.Errorf("failed to create step run: %w", err)
	}
	return nil
}

// updateStepRunTx writes a step run of one of the tenant's runs that has
// not finished; one that finished meanwhile (or is not the tenant's) fails
// the batch.
func updateStepRunTx(ctx context.Context, tx *sql.Tx, tenantID shared.ID, sr *scanrun.StepRun) error {
	args, err := stepRunUpdateArgs(sr)
	if err != nil {
		return err
	}
	args = append(args, tenantID.String())
	res, err := tx.ExecContext(ctx, stepRunUpdateSQL+`
		  AND scan_run_id IN (SELECT id FROM scan_runs WHERE tenant_id = $18)`, args...)
	if err != nil {
		return fmt.Errorf("failed to update step run: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var exists bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS (SELECT 1 FROM scan_run_steps s JOIN scan_runs r ON r.id = s.scan_run_id
			               WHERE s.id = $1 AND r.tenant_id = $2)`,
			sr.ID.String(), tenantID.String()).Scan(&exists); err != nil {
			return fmt.Errorf("failed to check step run: %w", err)
		}
		if !exists {
			return fmt.Errorf("command batch: step run: %w", shared.ErrNotFound)
		}
		return scanrun.ErrStepRunAlreadyFinished
	}
	return nil
}
