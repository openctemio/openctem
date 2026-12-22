package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/sourcescope"
)

// ConnectorScopeRepository stores what a scanner connector's source is set
// to scan (docs/architecture/tenable-sc-connector.md, "Configured scope").
// Every query is tenant-scoped; an integration is always matched together
// with its tenant.
type ConnectorScopeRepository struct {
	db *DB
}

// NewConnectorScopeRepository creates the repository.
func NewConnectorScopeRepository(db *DB) *ConnectorScopeRepository {
	return &ConnectorScopeRepository{db: db}
}

const (
	// staleScopeParts is how long the parts of a pull that was never
	// applied are kept.
	staleScopeParts = 7 * 24 * time.Hour
	// listedScopeEntriesSQL is how many entries of each kind a list row
	// carries, as the text of the query's array slices (a constant, so the
	// statement stays constant text).
	listedScopeEntriesSQL = "20"
)

// StagePart keeps one part of a pull until all of them arrived. The same
// part twice (a report ingested again) is one part.
func (r *ConnectorScopeRepository) StagePart(ctx context.Context, tenantID, commandID shared.ID, p sourcescope.Part) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("encode scope part: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `INSERT INTO connector_scope_parts (tenant_id, command_id, part, parts, payload)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, command_id, part) DO UPDATE SET parts = EXCLUDED.parts, payload = EXCLUDED.payload`,
		tenantID.String(), commandID.String(), p.Part, p.Parts, raw); err != nil {
		return fmt.Errorf("stage scope part: %w", err)
	}
	return nil
}

// StagedParts returns the parts a command reported.
func (r *ConnectorScopeRepository) StagedParts(ctx context.Context, tenantID, commandID shared.ID) ([]sourcescope.Part, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT payload FROM connector_scope_parts
		WHERE tenant_id = $1 AND command_id = $2 ORDER BY part LIMIT $3`, tenantID.String(), commandID.String(), sourcescope.MaxParts+1)
	if err != nil {
		return nil, fmt.Errorf("read scope parts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []sourcescope.Part
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan scope part: %w", err)
		}
		var p sourcescope.Part
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("decode scope part: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DiscardParts removes a command's staged parts, and the tenant's parts of
// pulls that were never applied and are too old to be.
func (r *ConnectorScopeRepository) DiscardParts(ctx context.Context, tenantID, commandID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM connector_scope_parts
		WHERE tenant_id = $1 AND (command_id = $2 OR created_at < $3)`,
		tenantID.String(), commandID.String(), time.Now().UTC().Add(-staleScopeParts)); err != nil {
		return fmt.Errorf("discard scope parts: %w", err)
	}
	return nil
}

// Apply makes sc the integration's configured scope, in one transaction:
// its objects are added or updated, and an object the source no longer lists
// is marked gone, only when its kind was read completely. Nothing is
// deleted. An integration of another tenant is not found.
func (r *ConnectorScopeRepository) Apply(ctx context.Context, tenantID, integrationID shared.ID, sc sourcescope.Scope, at time.Time) (sourcescope.Change, error) {
	var ch sourcescope.Change
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return ch, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// One pull of an integration at a time.
	var one int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM integrations WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE`,
		tenantID.String(), integrationID.String()).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ch, shared.ErrNotFound
		}
		return ch, fmt.Errorf("lock integration: %w", err)
	}
	known, err := scopeObjectsTx(ctx, tx, tenantID, integrationID)
	if err != nil {
		return ch, err
	}
	for _, o := range sc.Objects {
		prev, had := known[o.Key()]
		if had {
			o = sourcescope.MergeKnown(prev.Object, o)
			delete(known, o.Key())
		}
		if err := upsertScopeObject(ctx, tx, tenantID, integrationID, o, at); err != nil {
			return ch, err
		}
		switch {
		case !had:
			ch.Added++
		case prev.GoneAt != nil:
			ch.Returned++
		case !sourcescope.SameEntries(prev.Object, o):
			ch.Updated++
		}
	}
	var gone []string
	for _, o := range known {
		if o.GoneAt == nil && sc.CompleteKind(o.Kind) {
			gone = append(gone, o.ID)
		}
	}
	if len(gone) > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE connector_scope_objects SET gone_at = $3
			WHERE tenant_id = $1 AND id = ANY($2::uuid[]) AND gone_at IS NULL`, tenantID.String(), pq.Array(gone), at.UTC()); err != nil {
			return ch, fmt.Errorf("mark scope objects gone: %w", err)
		}
	}
	ch.Gone = len(gone)
	if err := tx.Commit(); err != nil {
		return ch, fmt.Errorf("commit: %w", err)
	}
	return ch, nil
}

const scopeObjectColumns = `id, integration_id, kind, source_id, name, source_type, definition, asset_list_ids, policy_id, repository_id,
	zone_id, schedule, last_run_at, incomplete, first_seen_at, last_seen_at, gone_at, cardinality(ranges), cardinality(names)`

func scanScopeObject(rows *sql.Rows) (sourcescope.Stored, error) {
	var (
		o             sourcescope.Stored
		lists         pq.StringArray
		ranges, names pq.StringArray
		lastRun, gone sql.NullTime
	)
	if err := rows.Scan(&o.ID, &o.IntegrationID, &o.Kind, &o.SourceID, &o.Name, &o.Type, &o.Definition, &lists, &o.PolicyID, &o.RepositoryID,
		&o.ZoneID, &o.Schedule, &lastRun, &o.Incomplete, &o.FirstSeenAt, &o.LastSeenAt, &gone, &o.RangeCount, &o.NameCount,
		&ranges, &names); err != nil {
		return o, fmt.Errorf("scan scope object: %w", err)
	}
	o.AssetListIDs, o.Ranges, o.Names = lists, ranges, names
	if lastRun.Valid {
		o.LastRunAt = lastRun.Time.UTC().Format(time.RFC3339)
	}
	if gone.Valid {
		t := gone.Time.UTC()
		o.GoneAt = &t
	}
	return o, nil
}

func scopeObjectsTx(ctx context.Context, tx *sql.Tx, tenantID, integrationID shared.ID) (map[string]sourcescope.Stored, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+scopeObjectColumns+`, ranges, names FROM connector_scope_objects
		WHERE tenant_id = $1 AND integration_id = $2`, tenantID.String(), integrationID.String())
	if err != nil {
		return nil, fmt.Errorf("read scope objects: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[string]sourcescope.Stored{}
	for rows.Next() {
		o, err := scanScopeObject(rows)
		if err != nil {
			return nil, err
		}
		out[o.Key()] = o
	}
	return out, rows.Err()
}

func upsertScopeObject(ctx context.Context, tx *sql.Tx, tenantID, integrationID shared.ID, o sourcescope.Object, at time.Time) error {
	var lastRun any
	if o.LastRunAt != "" {
		lastRun = o.LastRunAt
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO connector_scope_objects (tenant_id, integration_id, kind, source_id, name, source_type,
			ranges, names, definition, asset_list_ids, policy_id, repository_id, zone_id, schedule, last_run_at, incomplete, first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $17)
		ON CONFLICT (tenant_id, integration_id, kind, source_id) DO UPDATE SET
			name = EXCLUDED.name, source_type = EXCLUDED.source_type, ranges = EXCLUDED.ranges, names = EXCLUDED.names,
			definition = EXCLUDED.definition, asset_list_ids = EXCLUDED.asset_list_ids, policy_id = EXCLUDED.policy_id,
			repository_id = EXCLUDED.repository_id, zone_id = EXCLUDED.zone_id, schedule = EXCLUDED.schedule,
			last_run_at = COALESCE(EXCLUDED.last_run_at, connector_scope_objects.last_run_at),
			incomplete = EXCLUDED.incomplete, last_seen_at = EXCLUDED.last_seen_at, gone_at = NULL`,
		tenantID.String(), integrationID.String(), o.Kind, o.SourceID, o.Name, o.Type, pq.Array(vaStrings(o.Ranges)), pq.Array(vaStrings(o.Names)),
		o.Definition, pq.Array(vaStrings(o.AssetListIDs)), o.PolicyID, o.RepositoryID, o.ZoneID, o.Schedule, lastRun, o.Incomplete, at.UTC())
	if err != nil {
		return fmt.Errorf("store scope object: %w", err)
	}
	return nil
}

// List returns an integration's scope objects, the ones still listed by the
// source first, each with its first entries, and how many match.
func (r *ConnectorScopeRepository) List(ctx context.Context, tenantID, integrationID shared.ID, f sourcescope.Filter) ([]sourcescope.Stored, int, error) {
	where := []string{"tenant_id = $1 AND integration_id = $2"}
	args := []any{tenantID.String(), integrationID.String()}
	if f.Kind != "" {
		args = append(args, f.Kind)
		where = append(where, fmt.Sprintf("kind = $%d", len(args)))
	}
	if f.Search != "" {
		args = append(args, "%"+escapeLikePattern(f.Search)+"%")
		where = append(where, fmt.Sprintf("name ILIKE $%d", len(args)))
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM connector_scope_objects WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count scope objects: %w", err)
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := r.db.QueryContext(ctx, `SELECT `+scopeObjectColumns+`, ranges[1:`+listedScopeEntriesSQL+`], names[1:`+listedScopeEntriesSQL+`] FROM connector_scope_objects WHERE `+cond+`
		ORDER BY gone_at IS NOT NULL, array_position(ARRAY['scan','asset_list','repository','scan_zone'], kind), lower(name), id
		LIMIT $`+strconv.Itoa(len(args)-1)+` OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list scope objects: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []sourcescope.Stored{}
	for rows.Next() {
		o, err := scanScopeObject(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, o)
	}
	return out, total, rows.Err()
}

// Get returns one object with every entry.
func (r *ConnectorScopeRepository) Get(ctx context.Context, tenantID, integrationID, id shared.ID) (sourcescope.Stored, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+scopeObjectColumns+`, ranges, names FROM connector_scope_objects
		WHERE tenant_id = $1 AND integration_id = $2 AND id = $3`, tenantID.String(), integrationID.String(), id.String())
	if err != nil {
		return sourcescope.Stored{}, fmt.Errorf("read scope object: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return sourcescope.Stored{}, fmt.Errorf("read scope object: %w", err)
		}
		return sourcescope.Stored{}, shared.ErrNotFound
	}
	return scanScopeObject(rows)
}
