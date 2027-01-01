package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// maxMCPConnections bounds a connections list (one organization).
const maxMCPConnections = 500

// ListConnections implements mcpoauth.ConnectionRepository: the grants of an
// organization that can still be used, of one user when userID is set, newest
// first.
func (r *MCPOAuthRepository) ListConnections(ctx context.Context, tenantID shared.ID, userID *shared.ID, now time.Time) ([]mcpoauth.Connection, error) {
	q := mcpGrantSelectCols + `, u.name, u.email, ` + approvedBeforeChange("g") + `
		FROM mcp_oauth_grants g
		JOIN mcp_oauth_clients c ON c.id = g.client_ref
		JOIN users u ON u.id = g.user_id
		WHERE g.tenant_id = $1 AND g.revoked_at IS NULL AND g.expires_at > $2 AND ($3::uuid IS NULL OR g.user_id = $3::uuid)
		  AND NOT ` + approvedBeforeChange("g") + `
		  AND ` + usableGrant("g", "$2") + `
		ORDER BY g.created_at DESC
		LIMIT ` + fmt.Sprint(maxMCPConnections)
	rows, err := r.db.QueryContext(ctx, q, tenantID.String(), now, nullableID(userID))
	if err != nil {
		return nil, fmt.Errorf("list mcp connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []mcpoauth.Connection{}
	for rows.Next() {
		var c mcpoauth.Connection
		g, err := scanMCPGrantRow(rows, &c.UserName, &c.UserEmail)
		if err != nil {
			return nil, fmt.Errorf("scan mcp connection: %w", err)
		}
		c.Grant = *g
		out = append(out, c)
	}
	return out, rows.Err()
}

// LastUnreceived implements mcpoauth.ConnectionRepository.
func (r *MCPOAuthRepository) LastUnreceived(ctx context.Context, tenantID, userID shared.ID, since, now time.Time) (*mcpoauth.Unreceived, error) {
	var (
		u  mcpoauth.Unreceived
		at sql.NullTime
	)
	err := r.db.QueryRowContext(ctx, `
		SELECT c.name, r.approved_at
		  FROM mcp_oauth_requests r JOIN mcp_oauth_clients c ON c.id = r.client_ref
		 WHERE r.tenant_id = $1 AND r.user_id = $2 AND r.flow = 'code' AND r.status = 'approved'
		   AND r.approved_at > $3 AND r.code_expires_at <= $4
		   AND NOT EXISTS (
		       SELECT 1 FROM mcp_oauth_requests n
		        WHERE n.tenant_id = r.tenant_id AND n.user_id = r.user_id AND n.client_ref = r.client_ref
		          AND n.status = 'redeemed' AND n.approved_at > r.approved_at)
		 ORDER BY r.approved_at DESC
		 LIMIT 1`, tenantID.String(), userID.String(), since, now).Scan(&u.ClientName, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the last unreceived mcp sign-in: %w", err)
	}
	u.AllowedAt = at.Time
	return &u, nil
}

// GetGrant implements mcpoauth.ConnectionRepository.
func (r *MCPOAuthRepository) GetGrant(ctx context.Context, tenantID, grantID shared.ID) (*mcpoauth.Grant, error) {
	q := mcpGrantSelectCols + `, '', '', ` + approvedBeforeChange("g") + `
		FROM mcp_oauth_grants g
		JOIN mcp_oauth_clients c ON c.id = g.client_ref
		JOIN users u ON u.id = g.user_id
		WHERE g.tenant_id = $1 AND g.id = $2`
	var name, email string
	g, err := scanMCPGrantRow(r.db.QueryRowContext(ctx, q, tenantID.String(), grantID.String()), &name, &email)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, mcpoauth.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp grant: %w", err)
	}
	return g, nil
}

// scanMCPGrantRow scans mcpGrantSelectCols followed by two text columns and
// whether the approval is older than the last change of the person's
// credentials.
func scanMCPGrantRow(row rowScanner, extra1, extra2 *string) (*mcpoauth.Grant, error) {
	var (
		g                            mcpoauth.Grant
		id, tenantID, userID         string
		scopes                       []string
		lastUsed, revoked            sql.NullTime
		cid, ctenant                 sql.NullString
		ckind, flow                  string
		cfetched, cexpires, cblocked sql.NullTime
		details                      sql.NullTime
	)
	if err := row.Scan(&id, &tenantID, &userID, &g.Resource, pq.Array(&scopes), &g.CreatedAt, &lastUsed,
		&g.LastUsedIP, &g.ExpiresAt, &revoked, &g.RevokedReason, &g.DPoPJKT, &g.FullData, &g.FollowsPerson, &g.ReachWideSeen, &details, &g.WideRead, &flow, &g.SecondFactor, &g.AskFirst,
		&cid, &g.Client.ClientID, &ckind, &ctenant, &g.Client.Name, pq.Array(&g.Client.RedirectURIs),
		&cfetched, &cexpires, &cblocked, &g.Client.CreatedAt, extra1, extra2, &g.Superseded); err != nil {
		return nil, err
	}
	g.ID = shared.MustIDFromString(id)
	g.FindingDetails = details.Time
	g.Flow = mcpoauth.Flow(flow)
	g.TenantID = shared.MustIDFromString(tenantID)
	g.UserID = shared.MustIDFromString(userID)
	g.Scopes = toScopes(scopes)
	g.LastUsedAt = timePtr(lastUsed)
	g.RevokedAt = timePtr(revoked)
	g.Client.ID = shared.MustIDFromString(cid.String)
	g.Client.Kind = mcpoauth.ClientKind(ckind)
	g.Client.TenantID = idPtr(ctenant)
	g.Client.FetchedAt = timePtr(cfetched)
	g.Client.ExpiresAt = timePtr(cexpires)
	g.Client.BlockedAt = timePtr(cblocked)
	return &g, nil
}

// ListClientsForPlatform implements mcpoauth.ConnectionRepository: one page
// of clients, newest first, with how many active connections each has and in
// how many organizations, and the total matching f. Counts only, no tenant
// data (platform admin console).
func (r *MCPOAuthRepository) ListClientsForPlatform(ctx context.Context, f mcpoauth.ClientFilter, limit, offset int, now time.Time) ([]mcpoauth.ClientUsage, int, error) {
	where := `WHERE ($1 = '' OR c.client_id ILIKE '%' || $1 || '%' OR c.name ILIKE '%' || $1 || '%')
		AND ($2::boolean IS NULL OR (c.blocked_at IS NOT NULL) = $2)`
	var blocked any
	if f.Blocked != nil {
		blocked = *f.Blocked
	}
	var total int
	if err := r.db.QueryRowContext(ctx, `SELECT count(*) FROM mcp_oauth_clients c `+where,
		escapeLikePattern(f.Q), blocked).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count mcp clients: %w", err)
	}
	live := `g.revoked_at IS NULL AND g.expires_at > $3 AND NOT ` + approvedBeforeChange("g") + ` AND ` + usableGrant("g", "$3")
	q := `SELECT ` + mcpClientColumns + `,
			COUNT(g.id) FILTER (WHERE ` + live + `),
			COUNT(DISTINCT g.tenant_id) FILTER (WHERE ` + live + `),
			MAX(g.last_used_at)
		FROM mcp_oauth_clients c
		LEFT JOIN mcp_oauth_grants g ON g.client_ref = c.id
		LEFT JOIN users u ON u.id = g.user_id
		` + where + `
		GROUP BY c.id
		ORDER BY c.created_at DESC, c.id
		LIMIT $4 OFFSET $5`
	rows, err := r.db.QueryContext(ctx, q, escapeLikePattern(f.Q), blocked, now, limit, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list mcp clients: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []mcpoauth.ClientUsage{}
	for rows.Next() {
		var (
			u                             mcpoauth.ClientUsage
			id, tenantID                  sql.NullString
			kind                          string
			fetched, expires, blocked, lu sql.NullTime
		)
		if err := rows.Scan(&id, &u.Client.ClientID, &kind, &tenantID, &u.Client.Name, pq.Array(&u.Client.RedirectURIs),
			&fetched, &expires, &blocked, &u.Client.CreatedAt, &u.ActiveConnections, &u.Organizations, &lu); err != nil {
			return nil, 0, fmt.Errorf("scan mcp client: %w", err)
		}
		u.Client.ID = shared.MustIDFromString(id.String)
		u.Client.Kind = mcpoauth.ClientKind(kind)
		u.Client.TenantID = idPtr(tenantID)
		u.Client.FetchedAt = timePtr(fetched)
		u.Client.ExpiresAt = timePtr(expires)
		u.Client.BlockedAt = timePtr(blocked)
		u.LastUsedAt = timePtr(lu)
		out = append(out, u)
	}
	return out, total, rows.Err()
}

// SetClientBlockedForPlatform implements mcpoauth.ConnectionRepository. A
// blocked client cannot authorize, its existing tokens stop working, and the work
// people gave it ends.
func (r *MCPOAuthRepository) SetClientBlockedForPlatform(ctx context.Context, clientRef shared.ID, blocked bool, now time.Time) error {
	var at any
	if blocked {
		at = now
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("block mcp client: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_clients SET blocked_at = $2, updated_at = $3 WHERE id = $1`, clientRef.String(), at, now)
	if err != nil {
		return fmt.Errorf("block mcp client: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return mcpoauth.ErrNotFound
	}
	if blocked {
		if err := endWorkOfBlockedClient(ctx, tx, clientRef); err != nil {
			return fmt.Errorf("end the work of a blocked mcp client: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("block mcp client: %w", err)
	}
	return nil
}
