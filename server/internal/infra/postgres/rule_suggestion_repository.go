package postgres

// Read-only counts behind rule suggestions: the tags, crown jewels,
// criticality, asset groups and declared licenses of one organization,
// narrowed to the assets the caller may list. Every query filters on
// tenant_id, is capped by a LIMIT and runs under a short deadline.
// Design: server/docs/architecture/rule-suggestions.md.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/rulesuggest"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// ruleSuggestTimeout bounds each count: suggestions are a convenience, a
// slow organization gets templates rather than a slow dialog.
const ruleSuggestTimeout = 3 * time.Second

// RuleSuggestionRepository implements rulesuggest.Store.
type RuleSuggestionRepository struct {
	db *DB
}

var _ rulesuggest.Store = (*RuleSuggestionRepository)(nil)

// NewRuleSuggestionRepository creates the repository.
func NewRuleSuggestionRepository(db *DB) *RuleSuggestionRepository {
	return &RuleSuggestionRepository{db: db}
}

func clampLimit(limit int) int {
	if limit <= 0 || limit > 50 {
		return 20
	}
	return limit
}

// TagCounts returns the tags of the tenant's live assets the scope admits,
// most used first; only, when set, keeps those tag values
// (case-insensitive).
func (r *RuleSuggestionRepository) TagCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, only []string, limit int) ([]rulesuggest.Count, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	args := &sqlArgs{}
	q := `SELECT tag, count(*) FROM assets a CROSS JOIN LATERAL unnest(a.tags) AS tag
		WHERE a.tenant_id = ` + args.add(tenantID.String()) + ` AND a.deleted_at IS NULL`
	if len(only) > 0 {
		q += ` AND lower(tag) = ANY(` + args.add(pq.Array(only)) + `::text[])`
	}
	q += args.scope("a.id", scope)
	q += fmt.Sprintf(` GROUP BY tag ORDER BY count(*) DESC, tag LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: tag counts: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.Count{}
	for rows.Next() {
		var c rulesuggest.Count
		if err := rows.Scan(&c.Value, &c.N); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan tag: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (r *RuleSuggestionRepository) countAssets(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, cond func(*sqlArgs) string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	args := &sqlArgs{}
	q := `SELECT count(*) FROM assets a WHERE a.tenant_id = ` + args.add(tenantID.String()) +
		` AND a.deleted_at IS NULL AND ` + cond(args) + args.scope("a.id", scope)
	var n int
	if err := r.db.QueryRowContext(ctx, q, args.vals...).Scan(&n); err != nil {
		return 0, fmt.Errorf("rule suggestions: count assets: %w", err)
	}
	return n, nil
}

// CrownJewelCount counts the crown jewels the scope admits.
func (r *RuleSuggestionRepository) CrownJewelCount(ctx context.Context, tenantID shared.ID, scope *shared.DataScope) (int, error) {
	return r.countAssets(ctx, tenantID, scope, func(*sqlArgs) string { return `a.is_crown_jewel = true` })
}

// CriticalityCount counts the assets of these criticality levels the scope
// admits.
func (r *RuleSuggestionRepository) CriticalityCount(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, levels []string) (int, error) {
	return r.countAssets(ctx, tenantID, scope, func(a *sqlArgs) string {
		return `a.criticality = ANY(` + a.add(pq.Array(levels)) + `::text[])`
	})
}

// LicenseCounts returns the single licenses the tenant's package links
// declare on assets the scope admits, with their catalog category ("" when
// the catalog does not know them), most used first. Expressions ("MIT OR
// Apache-2.0") are left out: a rule matches one license or a category.
func (r *RuleSuggestionRepository) LicenseCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]rulesuggest.LicenseCount, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	args := &sqlArgs{}
	// MATERIALIZED keeps the id check on the few distinct values: pushed
	// into the scan it ran once per package link (20x slower measured).
	q := `WITH used AS MATERIALIZED (
		SELECT lic, count(*) AS n FROM asset_software s CROSS JOIN LATERAL unnest(s.licenses) AS lic
		WHERE s.tenant_id = ` + args.add(tenantID.String()) + ` AND s.source = 'package'` + args.scope("s.asset_id", scope) + `
		GROUP BY lic)
		SELECT u.lic, COALESCE((SELECT c.category FROM licenses c WHERE lower(COALESCE(c.spdx_id, c.id)) = lower(u.lic) LIMIT 1), ''), u.n
		FROM used u WHERE u.lic ~ '^[A-Za-z0-9.+:-]{1,128}$'` + fmt.Sprintf(` ORDER BY u.n DESC, u.lic LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: license counts: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.LicenseCount{}
	for rows.Next() {
		var c rulesuggest.LicenseCount
		if err := rows.Scan(&c.License, &c.Category, &c.N); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan license: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AssetGroupCounts returns the tenant's asset groups with members the scope
// admits, counted over those members, largest first.
func (r *RuleSuggestionRepository) AssetGroupCounts(ctx context.Context, tenantID shared.ID, scope *shared.DataScope, limit int) ([]rulesuggest.NamedCount, error) {
	ctx, cancel := context.WithTimeout(ctx, ruleSuggestTimeout)
	defer cancel()
	args := &sqlArgs{}
	tenant := args.add(tenantID.String())
	q := `SELECT g.id, g.name, count(*) FROM asset_groups g
		JOIN asset_group_members m ON m.asset_group_id = g.id
		JOIN assets a ON a.id = m.asset_id AND a.tenant_id = g.tenant_id AND a.deleted_at IS NULL
		WHERE g.tenant_id = ` + tenant + args.scope("a.id", scope) +
		fmt.Sprintf(` GROUP BY g.id, g.name ORDER BY count(*) DESC, g.name LIMIT %d`, clampLimit(limit))
	rows, err := r.db.QueryContext(ctx, q, args.vals...)
	if err != nil {
		return nil, fmt.Errorf("rule suggestions: asset groups: %w", err)
	}
	defer rows.Close()
	out := []rulesuggest.NamedCount{}
	for rows.Next() {
		var c rulesuggest.NamedCount
		if err := rows.Scan(&c.ID, &c.Name, &c.N); err != nil {
			return nil, fmt.Errorf("rule suggestions: scan asset group: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GroupName returns the name of the tenant's team; shared.ErrNotFound for
// a team of another tenant or none.
func (r *RuleSuggestionRepository) GroupName(ctx context.Context, tenantID, groupID shared.ID) (string, error) {
	var name string
	err := r.db.QueryRowContext(ctx, `SELECT name FROM groups WHERE id = $1 AND tenant_id = $2`,
		groupID.String(), tenantID.String()).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: group not found", shared.ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("rule suggestions: group: %w", err)
	}
	return name, nil
}
