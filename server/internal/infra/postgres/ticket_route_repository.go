package postgres

// Ticket routes (docs/architecture/ticket-routing.md): the organization's
// ordered table and the asset facts routes match. Every query carries the
// tenant.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/ticketroute"
)

// TicketRouteRepository stores ticket routes.
type TicketRouteRepository struct{ db *DB }

// NewTicketRouteRepository creates the repository.
func NewTicketRouteRepository(db *DB) *TicketRouteRepository { return &TicketRouteRepository{db: db} }

var _ ticketroute.Repository = (*TicketRouteRepository)(nil)

// ErrTicketRouteIntegration: a route names an integration that is not one
// of the tenant's (composite foreign key).
var ErrTicketRouteIntegration = fmt.Errorf("%w: a ticket route names an integration that does not exist", shared.ErrValidation)

// Get returns the tenant's table; Revision 0 when never saved.
func (r *TicketRouteRepository) Get(ctx context.Context, tenantID shared.ID) (ticketroute.Set, error) {
	var (
		set ticketroute.Set
		by  sql.NullString
	)
	err := r.db.QueryRowContext(ctx,
		`SELECT revision, updated_by, updated_at FROM ticket_route_sets WHERE tenant_id = $1`,
		tenantID.String()).Scan(&set.Revision, &by, &set.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ticketroute.Set{Routes: []ticketroute.Route{}}, nil
	}
	if err != nil {
		return set, fmt.Errorf("get ticket route set: %w", err)
	}
	set.UpdatedBy = optID(by)
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, enabled, kind, mode, restrict_destination, conditions, integration_id, project_key, issue_type, issue_type_id
		FROM ticket_routes WHERE tenant_id = $1 ORDER BY position`, tenantID.String())
	if err != nil {
		return set, fmt.Errorf("list ticket routes: %w", err)
	}
	defer func() { _ = rows.Close() }()
	set.Routes = []ticketroute.Route{}
	for rows.Next() {
		var (
			rt    ticketroute.Route
			id    string
			cond  []byte
			intID sql.NullString
		)
		if err := rows.Scan(&id, &rt.Name, &rt.Enabled, &rt.Kind, &rt.Mode, &rt.Restrict, &cond,
			&intID, &rt.Destination.ProjectKey, &rt.Destination.IssueType, &rt.Destination.IssueTypeID); err != nil {
			return set, fmt.Errorf("scan ticket route: %w", err)
		}
		if rt.ID, err = shared.IDFromString(id); err != nil {
			return set, fmt.Errorf("ticket route id: %w", err)
		}
		if err := json.Unmarshal(cond, &rt.Conditions); err != nil {
			return set, fmt.Errorf("ticket route conditions: %w", err)
		}
		rt.Destination.IntegrationID = optID(intID)
		set.Routes = append(set.Routes, rt)
	}
	if err := rows.Err(); err != nil {
		return set, fmt.Errorf("list ticket routes: %w", err)
	}
	return set, nil
}

// Replace stores routes as the tenant's whole table when the stored revision
// is still expected (0: never saved).
func (r *TicketRouteRepository) Replace(ctx context.Context, tenantID shared.ID, routes []ticketroute.Route, expected int64, by *shared.ID) (ticketroute.Set, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return ticketroute.Set{}, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var byArg any
	if by != nil {
		byArg = by.String()
	}
	var current int64
	err = tx.QueryRowContext(ctx, `SELECT revision FROM ticket_route_sets WHERE tenant_id = $1 FOR UPDATE`,
		tenantID.String()).Scan(&current)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		current = 0
	case err != nil:
		return ticketroute.Set{}, fmt.Errorf("lock ticket route set: %w", err)
	}
	if current != expected {
		return ticketroute.Set{}, ticketroute.ErrRevisionConflict
	}
	if current == 0 {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO ticket_route_sets (tenant_id, revision, updated_by) VALUES ($1, 1, $2)
			ON CONFLICT (tenant_id) DO NOTHING`, tenantID.String(), byArg)
		if err != nil {
			return ticketroute.Set{}, fmt.Errorf("create ticket route set: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ticketroute.Set{}, ticketroute.ErrRevisionConflict // a concurrent first save won
		}
	} else if _, err := tx.ExecContext(ctx, `
		UPDATE ticket_route_sets SET revision = revision + 1, updated_by = $2, updated_at = now()
		WHERE tenant_id = $1`, tenantID.String(), byArg); err != nil {
		return ticketroute.Set{}, fmt.Errorf("update ticket route set: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM ticket_routes WHERE tenant_id = $1`, tenantID.String()); err != nil {
		return ticketroute.Set{}, fmt.Errorf("clear ticket routes: %w", err)
	}
	for i, rt := range routes {
		cond, err := json.Marshal(rt.Conditions)
		if err != nil {
			return ticketroute.Set{}, fmt.Errorf("encode ticket route conditions: %w", err)
		}
		var intID any
		if rt.Destination.IntegrationID != nil {
			intID = rt.Destination.IntegrationID.String()
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO ticket_routes (tenant_id, id, position, name, enabled, kind, mode, restrict_destination,
				conditions, integration_id, project_key, issue_type, issue_type_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			tenantID.String(), rt.ID.String(), i, rt.Name, rt.Enabled, string(rt.Kind), string(rt.Mode), rt.Restrict,
			cond, intID, rt.Destination.ProjectKey, rt.Destination.IssueType, rt.Destination.IssueTypeID); err != nil {
			var pqErr *pq.Error
			if errors.As(err, &pqErr) && pqErr.Code == "23503" {
				return ticketroute.Set{}, ErrTicketRouteIntegration
			}
			return ticketroute.Set{}, fmt.Errorf("insert ticket route: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return ticketroute.Set{}, fmt.Errorf("commit ticket routes: %w", err)
	}
	return r.Get(ctx, tenantID)
}

// AssetFacts reads the routing facts of one of the tenant's assets: type,
// scope, criticality, its asset groups and the teams that own it. Group
// and owner rows of another tenant are never read (joined on tenant).
func (r *TicketRouteRepository) AssetFacts(ctx context.Context, tenantID, assetID shared.ID) (ticketroute.AssetFacts, error) {
	var (
		f              ticketroute.AssetFacts
		scope, crit    sql.NullString
		groups, owners pq.StringArray
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT a.id::text, a.asset_type, a.scope, a.criticality,
			ARRAY(SELECT g.id::text FROM asset_group_members m
				JOIN asset_groups g ON g.id = m.asset_group_id AND g.tenant_id = a.tenant_id
				WHERE m.asset_id = a.id ORDER BY 1),
			ARRAY(SELECT DISTINCT o.group_id::text FROM asset_owners o
				JOIN groups t ON t.id = o.group_id AND t.tenant_id = a.tenant_id
				WHERE o.asset_id = a.id AND o.group_id IS NOT NULL ORDER BY 1)
		FROM assets a WHERE a.tenant_id = $1 AND a.id = $2`,
		tenantID.String(), assetID.String()).Scan(&f.ID, &f.Type, &scope, &crit, &groups, &owners)
	if errors.Is(err, sql.ErrNoRows) {
		return ticketroute.AssetFacts{}, shared.ErrNotFound
	}
	if err != nil {
		return ticketroute.AssetFacts{}, fmt.Errorf("ticket route asset facts: %w", err)
	}
	f.Scope, f.Criticality = scope.String, crit.String
	f.GroupIDs, f.OwnerIDs = []string(groups), []string(owners)
	return f, nil
}
