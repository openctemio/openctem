package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// EdgeLinkRepository implements edgelink.Repository on edge_links and
// edge_sync_objects (RFC-159). Every query carries tenant_id; the key
// columns hold ciphertext only.
type EdgeLinkRepository struct {
	db *DB
}

// NewEdgeLinkRepository creates the repository.
func NewEdgeLinkRepository(db *DB) *EdgeLinkRepository { return &EdgeLinkRepository{db: db} }

var _ edgelink.Repository = (*EdgeLinkRepository)(nil)

const edgeLinkColumns = `id::text, tenant_id::text, name, link_id, mailbox, relay_sensor_id::text, status,
	COALESCE(sign_seed_enc, ''), COALESCE(decrypt_key_enc, ''),
	COALESCE(pairing_code_hash, ''), COALESCE(offer_name, ''), offer_object, offer_expires_at, offer_delivered,
	hello_sign_pub, hello_enc_pub, COALESCE(hello_check, ''), COALESCE(hello_version, ''), hello_received_at,
	edge_sign_pub, edge_enc_pub, approved_at, approved_by::text,
	scope_seq, scope_digest, scope_issued_at, scope_body_hash, scope_ack_seq, scope_resync, scope_expires_at,
	scope_dropped, scope_counts, COALESCE(pending_scope_name, ''), pending_scope, pending_attempts,
	page_seq, page_digest, page_issued_at, index_first, index_last, index_issued_at, resync,
	COALESCE(snapshot_id, ''), snapshot_started_at,
	open_command_id::text, next_sync_at, last_pull_at, COALESCE(last_error, ''), last_error_at,
	pages_total, reports_total, dropped_counts,
	created_by::text, created_at, updated_at, version, revoked_at,
	COALESCE(transport, ''), approve_failures`

func scanEdgeLink(row interface{ Scan(...any) error }) (*edgelink.Link, error) {
	var (
		l                                         edgelink.Link
		id, tenant                                string
		linkID                                    []byte
		relay, approvedBy, openCmd, createdBy     sql.NullString
		offerExp, helloAt, approvedAt, scopeAt    sql.NullTime
		scopeExp, pageAt, idxAt, snapAt, nextSync sql.NullTime
		lastPull, lastErrAt, revokedAt            sql.NullTime
		idxFirst, idxLast                         sql.NullInt64
		scopeSeq, scopeAck, pageSeq               int64
		dropped, counts, droppedCounts            []byte
		status, transport                         string
	)
	if err := row.Scan(&id, &tenant, &l.Name, &linkID, &l.Mailbox, &relay, &status,
		&l.SignSeedEnc, &l.DecryptKeyEnc,
		&l.PairingCodeHash, &l.OfferName, &l.OfferObject, &offerExp, &l.OfferDelivered,
		&l.HelloSignPub, &l.HelloEncPub, &l.HelloCheck, &l.HelloVersion, &helloAt,
		&l.EdgeSignPub, &l.EdgeEncPub, &approvedAt, &approvedBy,
		&scopeSeq, &l.ScopeDigest, &scopeAt, &l.ScopeBodyHash, &scopeAck, &l.ScopeResync, &scopeExp,
		&dropped, &counts, &l.PendingScopeName, &l.PendingScope, &l.PendingAttempts,
		&pageSeq, &l.PageDigest, &pageAt, &idxFirst, &idxLast, &idxAt, &l.Resync,
		&l.SnapshotID, &snapAt,
		&openCmd, &nextSync, &lastPull, &l.LastError, &lastErrAt,
		&l.PagesTotal, &l.ReportsTotal, &droppedCounts,
		&createdBy, &l.CreatedAt, &l.UpdatedAt, &l.Version, &revokedAt, &transport, &l.ApproveFailures); err != nil {
		return nil, err
	}
	var err error
	if l.ID, err = shared.IDFromString(id); err != nil {
		return nil, fmt.Errorf("edge link id: %w", err)
	}
	if l.TenantID, err = shared.IDFromString(tenant); err != nil {
		return nil, fmt.Errorf("edge link tenant: %w", err)
	}
	if len(linkID) != len(l.LinkID) {
		return nil, errors.New("edge link: stored link id has the wrong size")
	}
	copy(l.LinkID[:], linkID)
	l.Status = edgelink.Status(status)
	l.Transport = edgelink.Transport(transport)
	l.RelaySensorID = optionalID(relay)
	l.ApprovedBy = optionalID(approvedBy)
	l.OpenCommandID = optionalID(openCmd)
	l.CreatedBy = optionalID(createdBy)
	l.OfferExpiresAt = nullTimeValue(offerExp)
	l.HelloReceivedAt = nullTimeValue(helloAt)
	l.ApprovedAt = nullTimeValue(approvedAt)
	l.ScopeIssuedAt = nullTimeValue(scopeAt)
	l.ScopeExpiresAt = nullTimeValue(scopeExp)
	l.PageIssuedAt = nullTimeValue(pageAt)
	l.IndexIssuedAt = nullTimeValue(idxAt)
	l.SnapshotStartedAt = nullTimeValue(snapAt)
	l.NextSyncAt = nullTimeValue(nextSync)
	l.LastPullAt = nullTimeValue(lastPull)
	l.LastErrorAt = nullTimeValue(lastErrAt)
	l.RevokedAt = nullTimeValue(revokedAt)
	l.ScopeSeq, l.ScopeAckSeq, l.PageSeq = nonNeg(scopeSeq), nonNeg(scopeAck), nonNeg(pageSeq)
	if idxFirst.Valid {
		v := nonNeg(idxFirst.Int64)
		l.IndexFirst = &v
	}
	if idxLast.Valid {
		v := nonNeg(idxLast.Int64)
		l.IndexLast = &v
	}
	_ = json.Unmarshal(dropped, &l.ScopeDropped)
	_ = json.Unmarshal(counts, &l.ScopeCounts)
	_ = json.Unmarshal(droppedCounts, &l.DroppedCounts)
	return &l, nil
}

func nonNeg(v int64) uint64 {
	if v < 0 {
		return 0
	}
	return uint64(v)
}

// i64 stores a sequence number; sequence numbers never pass MaxInt64 (the
// cursor only moves one at a time).
func i64(v uint64) int64 {
	if v > 1<<63-1 {
		return 1<<63 - 1
	}
	return int64(v)
}

func i64Ptr(v *uint64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: i64(*v), Valid: true}
}

// edgeJSON encodes a list or map column; none is the empty value.
func edgeJSON(v any, none bool, empty string) []byte {
	if none {
		return []byte(empty)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(empty)
	}
	return b
}

// Create inserts a link.
func (r *EdgeLinkRepository) Create(ctx context.Context, l *edgelink.Link) error {
	return r.insert(ctx, r.db, l)
}

type edgeExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func (r *EdgeLinkRepository) insert(ctx context.Context, x edgeExecer, l *edgelink.Link) error {
	_, err := x.ExecContext(ctx, `
		INSERT INTO edge_links (id, tenant_id, name, link_id, mailbox, relay_sensor_id, status,
			sign_seed_enc, decrypt_key_enc, pairing_code_hash, offer_name, offer_object, offer_expires_at,
			next_sync_at, created_by, transport)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		l.ID.String(), l.TenantID.String(), l.Name, l.LinkID[:], l.Mailbox, nullIDPtr(l.RelaySensorID), string(l.Status),
		nullString(l.SignSeedEnc), nullString(l.DecryptKeyEnc), nullString(l.PairingCodeHash), nullString(l.OfferName),
		nullBytes(l.OfferObject), nullTime(l.OfferExpiresAt), nullTime(l.NextSyncAt), nullIDPtr(l.CreatedBy),
		nullString(string(l.Transport)))
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: a link with this name exists", shared.ErrConflict)
		}
		return fmt.Errorf("create edge link: %w", err)
	}
	return nil
}

// CreateLimited inserts a link unless the tenant already keeps maxLive live
// links or created maxPerHour in the last hour. The counts and the insert
// run in one transaction under one advisory lock per tenant, so concurrent
// creates cannot pass the bounds together.
func (r *EdgeLinkRepository) CreateLimited(ctx context.Context, l *edgelink.Link, maxLive, maxPerHour int, since time.Time) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("create edge link: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('edge_links:' || $1::text, 0))`,
		l.TenantID.String()); err != nil {
		return fmt.Errorf("create edge link: %w", err)
	}
	var live, recent int
	if err := tx.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE status NOT IN ('revoked', 'failed')),
		COUNT(*) FILTER (WHERE created_at >= $2)
		FROM edge_links WHERE tenant_id = $1`, l.TenantID.String(), since).Scan(&live, &recent); err != nil {
		return fmt.Errorf("create edge link: %w", err)
	}
	if live >= maxLive || recent >= maxPerHour {
		return edgelink.ErrLimit
	}
	if err := r.insert(ctx, tx, l); err != nil {
		return err
	}
	return tx.Commit()
}

// Get reads one of the tenant's links.
func (r *EdgeLinkRepository) Get(ctx context.Context, tenantID, id shared.ID) (*edgelink.Link, error) {
	l, err := scanEdgeLink(r.db.QueryRowContext(ctx,
		`SELECT `+edgeLinkColumns+` FROM edge_links WHERE tenant_id = $1 AND id = $2`, tenantID.String(), id.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, edgelink.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get edge link: %w", err)
	}
	return l, nil
}

// GetByOpenCommand finds the tenant's link whose open command is commandID.
func (r *EdgeLinkRepository) GetByOpenCommand(ctx context.Context, tenantID, commandID shared.ID) (*edgelink.Link, error) {
	l, err := scanEdgeLink(r.db.QueryRowContext(ctx,
		`SELECT `+edgeLinkColumns+` FROM edge_links WHERE tenant_id = $1 AND open_command_id = $2`, tenantID.String(), commandID.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, edgelink.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get edge link by command: %w", err)
	}
	return l, nil
}

func (r *EdgeLinkRepository) list(ctx context.Context, query string, args ...any) ([]*edgelink.Link, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list edge links: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*edgelink.Link
	for rows.Next() {
		l, err := scanEdgeLink(rows)
		if err != nil {
			return nil, fmt.Errorf("scan edge link: %w", err)
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// List returns the tenant's links, newest first (at most a few: the tenant
// keeps MaxLinksPerTenant live ones).
func (r *EdgeLinkRepository) List(ctx context.Context, tenantID shared.ID) ([]*edgelink.Link, error) {
	return r.list(ctx, `SELECT `+edgeLinkColumns+` FROM edge_links WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 200`,
		tenantID.String())
}

// ListDue lists live links (every tenant) that are due or hold an open
// command. Used only by the controller. Rows are partial on purpose (id,
// tenant, status and schedule only): the pass re-reads each link right
// before it works on it, and the sealed scope document can be megabytes.
func (r *EdgeLinkRepository) ListDue(ctx context.Context, now time.Time, limit int) ([]*edgelink.Link, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT id::text, tenant_id::text, status, next_sync_at FROM edge_links
		WHERE status IN ('pairing', 'awaiting_approval', 'active', 'revoking')
		  AND (open_command_id IS NOT NULL OR next_sync_at IS NULL OR next_sync_at <= $1)
		ORDER BY next_sync_at NULLS FIRST LIMIT $2`, now, limit)
	if err != nil {
		return nil, fmt.Errorf("list due edge links: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*edgelink.Link
	for rows.Next() {
		var (
			id, tenant, status string
			next               sql.NullTime
			l                  edgelink.Link
		)
		if err := rows.Scan(&id, &tenant, &status, &next); err != nil {
			return nil, fmt.Errorf("scan due edge link: %w", err)
		}
		if l.ID, err = shared.IDFromString(id); err != nil {
			return nil, err
		}
		if l.TenantID, err = shared.IDFromString(tenant); err != nil {
			return nil, err
		}
		l.Status, l.NextSyncAt = edgelink.Status(status), nullTimeValue(next)
		out = append(out, &l)
	}
	return out, rows.Err()
}

// CountLive counts the tenant's links that are not revoked or failed.
func (r *EdgeLinkRepository) CountLive(ctx context.Context, tenantID shared.ID) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM edge_links WHERE tenant_id = $1
		AND status NOT IN ('revoked', 'failed')`, tenantID.String()).Scan(&n)
	return n, err
}

// CountCreatedSince counts the tenant's links created since t.
func (r *EdgeLinkRepository) CountCreatedSince(ctx context.Context, tenantID shared.ID, t time.Time) (int, error) {
	var n int
	err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM edge_links WHERE tenant_id = $1 AND created_at >= $2`,
		tenantID.String(), t).Scan(&n)
	return n, err
}

// ClaimSyncDue moves next_sync_at from expected to next (compare-and-set).
func (r *EdgeLinkRepository) ClaimSyncDue(ctx context.Context, tenantID, id shared.ID, expected *time.Time, next time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `UPDATE edge_links SET next_sync_at = $4, updated_at = now()
		WHERE tenant_id = $1 AND id = $2 AND next_sync_at IS NOT DISTINCT FROM $3::timestamptz`,
		tenantID.String(), id.String(), nullTime(expected), next)
	if err != nil {
		return false, fmt.Errorf("claim edge link sync: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Update writes every mutable column of the link (tenant-scoped) if the row
// is still the version the link was read at and has not ended: a stale copy
// (a slow pass that loaded the link before a revoke or an approval) never
// overwrites the newer row, and a revoked or failed link never comes back.
// It returns ErrStale then; the caller re-reads and decides again. On success
// l.Version is the new version.
func (r *EdgeLinkRepository) Update(ctx context.Context, l *edgelink.Link) error {
	var ver int64
	err := r.db.QueryRowContext(ctx, `
		UPDATE edge_links SET
			name = $3, relay_sensor_id = $4, status = $5, sign_seed_enc = $6, decrypt_key_enc = $7,
			pairing_code_hash = $8, offer_name = $9, offer_object = $10, offer_expires_at = $11, offer_delivered = $12,
			hello_sign_pub = $13, hello_enc_pub = $14, hello_check = $15, hello_version = $16, hello_received_at = $17,
			edge_sign_pub = $18, edge_enc_pub = $19, approved_at = $20, approved_by = $21,
			scope_seq = $22, scope_digest = $23, scope_issued_at = $24, scope_body_hash = $25, scope_ack_seq = $26,
			scope_resync = $27, scope_expires_at = $28, scope_dropped = $29, scope_counts = $30,
			pending_scope_name = $31, pending_scope = $32, pending_attempts = $33,
			page_seq = $34, page_digest = $35, page_issued_at = $36, index_first = $37, index_last = $38,
			index_issued_at = $39, resync = $40, snapshot_id = $41, snapshot_started_at = $42,
			open_command_id = $43, next_sync_at = $44, last_pull_at = $45, last_error = $46, last_error_at = $47,
			pages_total = $48, reports_total = $49, dropped_counts = $50, revoked_at = $51, approve_failures = $53, updated_at = now(),
			version = version + 1
		WHERE tenant_id = $1 AND id = $2 AND version = $52 AND status NOT IN ('revoked', 'failed')
		RETURNING version`,
		l.TenantID.String(), l.ID.String(),
		l.Name, nullIDPtr(l.RelaySensorID), string(l.Status), nullString(l.SignSeedEnc), nullString(l.DecryptKeyEnc),
		nullString(l.PairingCodeHash), nullString(l.OfferName), nullBytes(l.OfferObject), nullTime(l.OfferExpiresAt), l.OfferDelivered,
		nullBytes(l.HelloSignPub), nullBytes(l.HelloEncPub), nullString(l.HelloCheck), nullString(l.HelloVersion), nullTime(l.HelloReceivedAt),
		nullBytes(l.EdgeSignPub), nullBytes(l.EdgeEncPub), nullTime(l.ApprovedAt), nullIDPtr(l.ApprovedBy),
		i64(l.ScopeSeq), nullBytes(l.ScopeDigest), nullTime(l.ScopeIssuedAt), nullBytes(l.ScopeBodyHash), i64(l.ScopeAckSeq),
		l.ScopeResync, nullTime(l.ScopeExpiresAt), edgeJSON(l.ScopeDropped, len(l.ScopeDropped) == 0, "[]"), edgeJSON(l.ScopeCounts, len(l.ScopeCounts) == 0, "{}"),
		nullString(l.PendingScopeName), nullBytes(l.PendingScope), l.PendingAttempts,
		i64(l.PageSeq), nullBytes(l.PageDigest), nullTime(l.PageIssuedAt), i64Ptr(l.IndexFirst), i64Ptr(l.IndexLast),
		nullTime(l.IndexIssuedAt), l.Resync, nullString(l.SnapshotID), nullTime(l.SnapshotStartedAt),
		nullIDPtr(l.OpenCommandID), nullTime(l.NextSyncAt), nullTime(l.LastPullAt), nullString(l.LastError), nullTime(l.LastErrorAt),
		l.PagesTotal, l.ReportsTotal, edgeJSON(l.DroppedCounts, len(l.DroppedCounts) == 0, "{}"), nullTime(l.RevokedAt),
		l.Version, l.ApproveFailures).Scan(&ver)
	if errors.Is(err, sql.ErrNoRows) {
		return r.missOrStale(ctx, l)
	}
	if err != nil {
		if isUniqueViolation(err) {
			return fmt.Errorf("%w: a link with this name exists", shared.ErrConflict)
		}
		return fmt.Errorf("update edge link: %w", err)
	}
	l.Version = ver
	return nil
}

// missOrStale tells a missing link from one that changed since it was read.
func (r *EdgeLinkRepository) missOrStale(ctx context.Context, l *edgelink.Link) error {
	var one int
	err := r.db.QueryRowContext(ctx, `SELECT 1 FROM edge_links WHERE tenant_id = $1 AND id = $2`,
		l.TenantID.String(), l.ID.String()).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return edgelink.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("update edge link: %w", err)
	}
	return edgelink.ErrStale
}

// PutObject spools one object for a command the link still holds open. The count check and the
// insert run in one statement, so concurrent uploads cannot pass the bound.
func (r *EdgeLinkRepository) PutObject(ctx context.Context, tenantID, linkID, commandID shared.ID, o edgelink.Object, maxObjects int) error {
	res, err := r.db.ExecContext(ctx, `
		INSERT INTO edge_sync_objects (tenant_id, link_id, command_id, kind, seq, data)
		SELECT $1, $2, $3, $4, $5, $6
		WHERE EXISTS (SELECT 1 FROM edge_links WHERE tenant_id = $1 AND id = $2 AND open_command_id = $3)
		  AND (SELECT COUNT(*) FROM edge_sync_objects WHERE tenant_id = $1 AND command_id = $3) < $7
		ON CONFLICT (tenant_id, command_id, kind, seq) DO NOTHING`,
		tenantID.String(), linkID.String(), commandID.String(), o.Kind, i64(o.Seq), o.Data, maxObjects)
	if err != nil {
		return fmt.Errorf("spool edge sync object: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// Either the slot or the bound is taken, or the link let go of the
		// job (revoked, settled) while the upload was in flight.
		var open bool
		if err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM edge_links
			WHERE tenant_id = $1 AND id = $2 AND open_command_id = $3)`,
			tenantID.String(), linkID.String(), commandID.String()).Scan(&open); err != nil {
			return fmt.Errorf("spool edge sync object: %w", err)
		}
		if !open {
			return edgelink.ErrJobClosed
		}
		return edgelink.ErrObjectExists
	}
	return nil
}

// Objects lists a command's spooled objects, by kind and sequence.
func (r *EdgeLinkRepository) Objects(ctx context.Context, tenantID, commandID shared.ID) ([]edgelink.Object, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT kind, seq, data FROM edge_sync_objects
		WHERE tenant_id = $1 AND command_id = $2 ORDER BY kind, seq`, tenantID.String(), commandID.String())
	if err != nil {
		return nil, fmt.Errorf("list edge sync objects: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []edgelink.Object
	for rows.Next() {
		var (
			o   edgelink.Object
			seq int64
		)
		if err := rows.Scan(&o.Kind, &seq, &o.Data); err != nil {
			return nil, err
		}
		o.Seq = nonNeg(seq)
		out = append(out, o)
	}
	return out, rows.Err()
}

// DeleteObjects removes a command's spooled objects.
func (r *EdgeLinkRepository) DeleteObjects(ctx context.Context, tenantID, commandID shared.ID) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM edge_sync_objects WHERE tenant_id = $1 AND command_id = $2`,
		tenantID.String(), commandID.String())
	return err
}
