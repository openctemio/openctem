package postgres

// Sensor results without a command: the tenant policy and the quarantine
// (docs/rfcs/RFC-040-platform-sensor-mutual-distrust.md §5.3, migration
// 000317).

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/sensorresult"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SensorResultRepository implements sensorresult.Repository.
type SensorResultRepository struct {
	db *DB
}

// NewSensorResultRepository creates the repository.
func NewSensorResultRepository(db *DB) *SensorResultRepository {
	return &SensorResultRepository{db: db}
}

var _ sensorresult.Repository = (*SensorResultRepository)(nil)

// GetPolicy returns the stored policy, or the default with Stored false.
func (r *SensorResultRepository) GetPolicy(ctx context.Context, tenantID shared.ID) (sensorresult.Policy, error) {
	p := sensorresult.DefaultPolicy(tenantID)
	var (
		mode      string
		updatedBy sql.NullString
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT mode, allow_advisory_evidence, updated_by, updated_at
		FROM sensor_result_policies WHERE tenant_id = $1`, tenantID.String()).
		Scan(&mode, &p.AllowAdvisoryEvidence, &updatedBy, &p.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, fmt.Errorf("failed to get sensor result policy: %w", err)
	}
	p.Stored = true
	if m, err := sensorresult.ParseMode(mode); err == nil {
		p.Mode = m
	}
	p.UpdatedBy = parseNullID(updatedBy)
	return p, nil
}

// SavePolicy upserts the policy, stamps updated_at and writes entry in the
// same transaction.
func (r *SensorResultRepository) SavePolicy(ctx context.Context, p *sensorresult.Policy, entry *audit.AuditLog) error {
	if _, err := sensorresult.ParseMode(string(p.Mode)); err != nil {
		return err
	}
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `
		INSERT INTO sensor_result_policies (tenant_id, mode, allow_advisory_evidence, updated_by, updated_at)
		VALUES ($1, $2, $3, $4::uuid, NOW())
		ON CONFLICT (tenant_id) DO UPDATE
		SET mode = EXCLUDED.mode, allow_advisory_evidence = EXCLUDED.allow_advisory_evidence,
		    updated_by = EXCLUDED.updated_by, updated_at = NOW()
		RETURNING updated_at`,
			p.TenantID.String(), string(p.Mode), p.AllowAdvisoryEvidence, nullIDString(p.UpdatedBy)).Scan(&p.UpdatedAt); err != nil {
			return err
		}
		return writeEntryTx(ctx, tx, entry)
	})
	if err != nil {
		return fmt.Errorf("failed to save sensor result policy: %w", err)
	}
	p.Stored = true
	return nil
}

// Create stores an item unless the tenant's or the sensor's pending items
// reached the limit, or the payload is larger than the quarantine keeps. The
// count and the insert run under a per-tenant transaction lock, so
// concurrent reports cannot overshoot the limit.
func (r *SensorResultRepository) Create(ctx context.Context, item *sensorresult.Item, limits sensorresult.Limits) error {
	if limits.MaxPayloadBytes > 0 && len(item.Payload) > limits.MaxPayloadBytes {
		return sensorresult.ErrFull
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin quarantine insert: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('sensor_result_quarantine:' || $1))`, item.TenantID.String()); err != nil {
		return fmt.Errorf("failed to lock quarantine: %w", err)
	}
	var segment sql.NullInt32
	if item.Segment != nil {
		segment = sql.NullInt32{Int32: int32(*item.Segment), Valid: true} //nolint:gosec // a v2 segment number is bounded by the protocol limits
	}
	// A report that ran again after a store error holds the same content
	// again: it is the item already waiting, not a second one.
	if item.ReportID != "" {
		var id string
		err := tx.QueryRowContext(ctx, `
			SELECT id, created_at FROM sensor_result_quarantine
			WHERE tenant_id = $1 AND sensor_id = $2 AND status = 'pending' AND report_id = $3 AND reason = $4
			  AND tool_name = $5 AND segment IS NOT DISTINCT FROM $6 AND payload_size = $7 AND payload = $8
			ORDER BY created_at LIMIT 1`, item.TenantID.String(), item.SensorID.String(), item.ReportID, string(item.Reason),
			item.ToolName, segment, len(item.Payload), item.Payload).Scan(&id, &item.CreatedAt)
		if err == nil {
			if item.ID, err = shared.IDFromString(id); err != nil {
				return fmt.Errorf("quarantined result id: %w", err)
			}
			item.Status, item.PayloadSize, item.Again = sensorresult.StatusPending, len(item.Payload), true
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("failed to look for the quarantined result: %w", err)
		}
	}
	var perTenant, perSensor int
	var tenantBytes int64
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*), COUNT(*) FILTER (WHERE sensor_id = $2), COALESCE(SUM(payload_size), 0)
		FROM sensor_result_quarantine
		WHERE tenant_id = $1 AND status = 'pending'`, item.TenantID.String(), item.SensorID.String()).
		Scan(&perTenant, &perSensor, &tenantBytes); err != nil {
		return fmt.Errorf("failed to count quarantine: %w", err)
	}
	if (limits.MaxPendingPerTenant > 0 && perTenant >= limits.MaxPendingPerTenant) ||
		(limits.MaxPendingPerSensor > 0 && perSensor >= limits.MaxPendingPerSensor) ||
		(limits.MaxPendingBytesPerTenant > 0 && tenantBytes+int64(len(item.Payload)) > limits.MaxPendingBytesPerTenant) {
		return sensorresult.ErrFull
	}

	if item.ID.IsZero() {
		item.ID = shared.NewID()
	}
	item.Status = sensorresult.StatusPending
	item.PayloadSize = len(item.Payload)
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO sensor_result_quarantine (id, tenant_id, sensor_id, sensor_type, protocol, route, report_id,
			segment, tool_name, reason, assets_count, findings_count, payload, payload_size, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'pending')
		RETURNING created_at`,
		item.ID.String(), item.TenantID.String(), item.SensorID.String(), item.SensorType, string(item.Protocol),
		item.Route, item.ReportID, segment, item.ToolName, string(item.Reason), item.AssetsCount, item.FindingsCount,
		item.Payload, item.PayloadSize).Scan(&item.CreatedAt); err != nil {
		return fmt.Errorf("failed to store quarantined result: %w", err)
	}
	// The audit entry of the hold (durablejob.WithEnqueue), with the item.
	if err := enqueueContextJobsTx(ctx, tx, nil); err != nil {
		return err
	}
	return tx.Commit()
}

const sensorResultColumns = `q.id, q.tenant_id, q.sensor_id, COALESCE(s.name, ''), q.sensor_type, q.protocol, q.route,
	q.report_id, q.segment, q.tool_name, q.reason, q.assets_count, q.findings_count, q.payload_size, q.status,
	q.created_at, q.reviewed_by, q.reviewed_at, q.result`

func scanSensorResultItem(sc interface{ Scan(...any) error }, extra ...any) (*sensorresult.Item, error) {
	var (
		it                       sensorresult.Item
		id, tenantID, sensorID   string
		protocol, reason, status string
		segment                  sql.NullInt32
		reviewedBy               sql.NullString
		reviewedAt               sql.NullTime
		result                   []byte
	)
	dest := []any{&id, &tenantID, &sensorID, &it.SensorName, &it.SensorType, &protocol, &it.Route,
		&it.ReportID, &segment, &it.ToolName, &reason, &it.AssetsCount, &it.FindingsCount, &it.PayloadSize, &status,
		&it.CreatedAt, &reviewedBy, &reviewedAt, &result}
	dest = append(dest, extra...)
	if err := scanNullAsZero(sc, dest...); err != nil {
		return nil, err
	}
	var err error
	if it.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("invalid quarantine id: %w", err)
	}
	if it.TenantID, err = shared.IDFromString(tenantID); err != nil {
		return nil, fmt.Errorf("invalid quarantine tenant id: %w", err)
	}
	if it.SensorID, err = shared.IDFromString(sensorID); err != nil {
		return nil, fmt.Errorf("invalid quarantine sensor id: %w", err)
	}
	it.Protocol = sensorresult.Protocol(protocol)
	it.Reason = sensorresult.Reason(reason)
	it.Status = sensorresult.Status(status)
	if segment.Valid {
		n := int(segment.Int32)
		it.Segment = &n
	}
	it.ReviewedBy = parseNullID(reviewedBy)
	if reviewedAt.Valid {
		t := reviewedAt.Time
		it.ReviewedAt = &t
	}
	if len(result) > 0 {
		it.Result = result
	}
	return &it, nil
}

// List returns a page of items without payloads, newest first.
func (r *SensorResultRepository) List(ctx context.Context, tenantID shared.ID, f sensorresult.ListFilter) ([]sensorresult.Item, int, error) {
	perPage := f.PerPage
	if perPage <= 0 || perPage > 100 {
		perPage = 25
	}
	page := f.Page
	if page <= 0 {
		page = 1
	}
	where := `q.tenant_id = $1`
	args := []any{tenantID.String()}
	if f.Status != "" {
		args = append(args, string(f.Status))
		where += fmt.Sprintf(" AND q.status = $%d", len(args))
	}
	if f.SensorID != nil {
		args = append(args, f.SensorID.String())
		where += fmt.Sprintf(" AND q.sensor_id = $%d", len(args))
	}

	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sensor_result_quarantine q WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count quarantined results: %w", err)
	}

	args = append(args, perPage, (page-1)*perPage)
	rows, err := r.db.QueryContext(ctx, `
		SELECT `+sensorResultColumns+`
		FROM sensor_result_quarantine q
		LEFT JOIN sensors s ON s.id = q.sensor_id AND s.tenant_id = q.tenant_id AND s.scope = 'organization'
		WHERE `+where+fmt.Sprintf(` ORDER BY q.created_at DESC, q.id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list quarantined results: %w", err)
	}
	defer rows.Close()
	out := make([]sensorresult.Item, 0)
	for rows.Next() {
		it, err := scanSensorResultItem(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("failed to scan quarantined result: %w", err)
		}
		out = append(out, *it)
	}
	return out, total, rows.Err()
}

// Get returns one item with its payload.
func (r *SensorResultRepository) Get(ctx context.Context, tenantID, id shared.ID) (*sensorresult.Item, error) {
	var payload []byte
	row := r.db.QueryRowContext(ctx, `
		SELECT `+sensorResultColumns+`, q.payload
		FROM sensor_result_quarantine q
		LEFT JOIN sensors s ON s.id = q.sensor_id AND s.tenant_id = q.tenant_id AND s.scope = 'organization'
		WHERE q.tenant_id = $1 AND q.id = $2`, tenantID.String(), id.String())
	it, err := scanSensorResultItem(row, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sensorresult.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get quarantined result: %w", err)
	}
	it.Payload = payload
	return it, nil
}

// writeEntryTx writes the audit entry of a decision as the last statement of
// its transaction: the entry's chain lock is held until the commit only.
func writeEntryTx(ctx context.Context, tx *sql.Tx, entry *audit.AuditLog) error {
	if entry == nil {
		return nil
	}
	return createAuditChunkTx(ctx, tx, []*audit.AuditLog{entry})
}

// Review moves a pending item to accepted or discarded, once, and writes entry
// in the same transaction.
func (r *SensorResultRepository) Review(ctx context.Context, tenantID, id shared.ID, to sensorresult.Status, by *shared.ID, entry sensorresult.EntryFor) error {
	if to != sensorresult.StatusAccepted && to != sensorresult.StatusDiscarded {
		return fmt.Errorf("%w: a review accepts or discards", shared.ErrValidation)
	}
	reviewed := false
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var result []byte
		err := tx.QueryRowContext(ctx, `
		UPDATE sensor_result_quarantine
		SET status = $3, reviewed_by = $4::uuid, reviewed_at = NOW(), applying_at = NULL,
		    payload = CASE WHEN $3 = 'discarded' THEN NULL ELSE payload END,
		    result = CASE WHEN $3 = 'accepted' THEN result - 'error' ELSE result END
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'
		  AND ($3 <> 'discarded' OR applying_at IS NULL OR applying_at < NOW() - interval '15 minutes')
		RETURNING result`,
			tenantID.String(), id.String(), string(to), nullTenant(by)).Scan(&result)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if entry != nil {
			applied, _ := sensorresult.ApplyState(result)
			e, err := entry(applied)
			if err != nil {
				return err
			}
			if err := writeEntryTx(ctx, tx, e); err != nil {
				return err
			}
		}
		reviewed = true
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to review quarantined result: %w", err)
	}
	if reviewed {
		return nil
	}
	var status string
	err = r.db.QueryRowContext(ctx, `SELECT status FROM sensor_result_quarantine WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String()).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return sensorresult.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("failed to read quarantined result: %w", err)
	}
	if status == string(sensorresult.StatusPending) {
		// A discard while an accept applies the item.
		return sensorresult.ErrBeingApplied
	}
	return sensorresult.ErrAlreadyReviewed
}

// SetResult stores what applying an item did. When the first accept was started
// and that the report is stored stay known.
func (r *SensorResultRepository) SetResult(ctx context.Context, tenantID, id shared.ID, result []byte) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE sensor_result_quarantine SET result = (COALESCE(result, '{}'::jsonb) - 'error') || $3::jsonb
		WHERE tenant_id = $1 AND id = $2`, tenantID.String(), id.String(), string(result)); err != nil {
		return fmt.Errorf("failed to store quarantined result outcome: %w", err)
	}
	return nil
}

// PurgeReviewed deletes reviewed items older than the cutoff.
func (r *SensorResultRepository) PurgeReviewed(ctx context.Context, before time.Time) (int, error) {
	res, err := execWithTimeout(ctx, r.db.DB, timeoutBatch, `
		DELETE FROM sensor_result_quarantine WHERE status <> 'pending' AND reviewed_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("failed to purge reviewed quarantined results: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// applyClaimTTL is how long an apply claim blocks another accept (a server
// that crashed while applying does not hold the item for ever).
const applyClaimTTL = 15 * time.Minute

// ClaimForApply marks a pending item as being applied, keeps when that was done
// first and returns the result earlier accepts left.
func (r *SensorResultRepository) ClaimForApply(ctx context.Context, tenantID, id shared.ID) ([]byte, error) {
	var before []byte
	err := r.db.QueryRowContext(ctx, `
		WITH held AS (
			SELECT id, result FROM sensor_result_quarantine
			WHERE tenant_id = $1 AND id = $2 AND status = 'pending'
			  AND (applying_at IS NULL OR applying_at < NOW() - make_interval(secs => $3))
			FOR UPDATE)
		UPDATE sensor_result_quarantine q
		SET applying_at = NOW(),
		    result = jsonb_build_object('apply_started_at', NOW()) || COALESCE(q.result, '{}'::jsonb)
		FROM held WHERE q.tenant_id = $1 AND q.id = held.id
		RETURNING held.result`,
		tenantID.String(), id.String(), applyClaimTTL.Seconds()).Scan(&before)
	if err == nil {
		return before, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("failed to claim quarantined result: %w", err)
	}
	var status string
	err = r.db.QueryRowContext(ctx, `SELECT status FROM sensor_result_quarantine WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String()).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sensorresult.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read quarantined result: %w", err)
	}
	if status != string(sensorresult.StatusPending) {
		return nil, sensorresult.ErrAlreadyReviewed
	}
	return nil, sensorresult.ErrBeingApplied
}

// ReleaseApply drops the apply claim of a pending item.
func (r *SensorResultRepository) ReleaseApply(ctx context.Context, tenantID, id shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `UPDATE sensor_result_quarantine SET applying_at = NULL
		WHERE tenant_id = $1 AND id = $2 AND status = 'pending'`, tenantID.String(), id.String()); err != nil {
		return fmt.Errorf("failed to release quarantined result: %w", err)
	}
	return nil
}

// PendingOutOfContractGroups implements sensorresult.Repository.
func (r *SensorResultRepository) PendingOutOfContractGroups(ctx context.Context, notBefore time.Time, tenantID, sensorID *shared.ID, limit int) ([]sensorresult.HeldGroup, error) {
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT q.tenant_id, q.sensor_id, q.tool_name
		FROM sensor_result_quarantine q
		JOIN sensors s ON s.id = q.sensor_id AND s.tenant_id = q.tenant_id AND s.scope = 'organization' AND s.status = 'active'
		WHERE q.status = 'pending' AND q.reason = $1 AND q.tool_name <> '' AND q.created_at > $2
		  AND (q.applying_at IS NULL OR q.applying_at < NOW() - make_interval(secs => $3))
		  AND ($4::uuid IS NULL OR q.tenant_id = $4::uuid)
		  AND ($5::uuid IS NULL OR q.sensor_id = $5::uuid)
		GROUP BY q.tenant_id, q.sensor_id, q.tool_name
		ORDER BY MIN(q.created_at), q.tenant_id, q.sensor_id, q.tool_name
		LIMIT $6`,
		string(sensorresult.ReasonOutOfContract), notBefore, applyClaimTTL.Seconds(), nullTenant(tenantID), nullTenant(sensorID), limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list held result groups: %w", err)
	}
	defer rows.Close()
	var out []sensorresult.HeldGroup
	for rows.Next() {
		var t, s string
		var g sensorresult.HeldGroup
		if err := rows.Scan(&t, &s, &g.ToolName); err != nil {
			return nil, fmt.Errorf("failed to scan held result group: %w", err)
		}
		if g.TenantID, err = shared.IDFromString(t); err != nil {
			return nil, fmt.Errorf("invalid tenant id: %w", err)
		}
		if g.SensorID, err = shared.IDFromString(s); err != nil {
			return nil, fmt.Errorf("invalid sensor id: %w", err)
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// PendingInGroup implements sensorresult.Repository. Every filter is in the
// WHERE clause, tenant first.
func (r *SensorResultRepository) PendingInGroup(ctx context.Context, g sensorresult.HeldGroup, notBefore, afterCreated time.Time, afterID shared.ID, limit int) ([]sensorresult.HeldRef, error) {
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	after := afterID.String()
	if afterID.IsZero() {
		after = uuidBeforeAll
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT q.id, q.created_at
		FROM sensor_result_quarantine q
		WHERE q.tenant_id = $1 AND q.sensor_id = $2 AND q.tool_name = $3
		  AND q.status = 'pending' AND q.reason = $4 AND q.created_at > $5
		  AND (q.created_at, q.id) > ($6, $7::uuid)
		  AND (q.applying_at IS NULL OR q.applying_at < NOW() - make_interval(secs => $8))
		ORDER BY q.created_at, q.id
		LIMIT $9`,
		g.TenantID.String(), g.SensorID.String(), g.ToolName, string(sensorresult.ReasonOutOfContract), notBefore,
		afterCreated, after, applyClaimTTL.Seconds(), limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list held results: %w", err)
	}
	defer rows.Close()
	var out []sensorresult.HeldRef
	for rows.Next() {
		var id string
		var ref sensorresult.HeldRef
		if err := rows.Scan(&id, &ref.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan held result: %w", err)
		}
		if ref.ID, err = shared.IDFromString(id); err != nil {
			return nil, fmt.Errorf("invalid quarantine id: %w", err)
		}
		out = append(out, ref)
	}
	return out, rows.Err()
}
