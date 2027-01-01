package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MCPOAuthRepository persists the OAuth state of the MCP endpoint
// (RFC-062): clients, authorization requests, grants and tokens. Codes and
// tokens arrive already hashed.
type MCPOAuthRepository struct {
	db *DB
}

// NewMCPOAuthRepository creates the repository.
func NewMCPOAuthRepository(db *DB) *MCPOAuthRepository {
	return &MCPOAuthRepository{db: db}
}

var _ mcpoauth.Repository = (*MCPOAuthRepository)(nil)

const mcpClientColumns = `c.id, c.client_id, c.kind, c.tenant_id, c.name, c.redirect_uris,
	c.metadata_fetched_at, c.metadata_expires_at, c.blocked_at, c.created_at`

func scanMCPClient(row rowScanner, c *mcpoauth.Client) error {
	var (
		id, tenantID sql.NullString
		kind         string
		fetched      sql.NullTime
		expires      sql.NullTime
		blocked      sql.NullTime
	)
	if err := row.Scan(&id, &c.ClientID, &kind, &tenantID, &c.Name, pq.Array(&c.RedirectURIs),
		&fetched, &expires, &blocked, &c.CreatedAt); err != nil {
		return err
	}
	c.ID = shared.MustIDFromString(id.String)
	c.Kind = mcpoauth.ClientKind(kind)
	c.TenantID = idPtr(tenantID)
	c.FetchedAt = timePtr(fetched)
	c.ExpiresAt = timePtr(expires)
	c.BlockedAt = timePtr(blocked)
	return nil
}

// UpsertClient implements mcpoauth.Repository.
func (r *MCPOAuthRepository) UpsertClient(ctx context.Context, c *mcpoauth.Client) (*mcpoauth.Client, error) {
	const q = `
		INSERT INTO mcp_oauth_clients AS c (client_id, kind, tenant_id, name, redirect_uris, metadata_fetched_at, metadata_expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (client_id) DO UPDATE SET
			name = CASE WHEN c.metadata_fetched_at > EXCLUDED.metadata_fetched_at THEN c.name ELSE EXCLUDED.name END,
			redirect_uris = CASE WHEN c.metadata_fetched_at > EXCLUDED.metadata_fetched_at THEN c.redirect_uris ELSE EXCLUDED.redirect_uris END,
			metadata_expires_at = CASE WHEN c.metadata_fetched_at > EXCLUDED.metadata_fetched_at THEN c.metadata_expires_at ELSE EXCLUDED.metadata_expires_at END,
			metadata_fetched_at = GREATEST(c.metadata_fetched_at, EXCLUDED.metadata_fetched_at),
			updated_at = now()
		WHERE c.kind = EXCLUDED.kind
		RETURNING ` + mcpClientColumns
	out := &mcpoauth.Client{}
	err := scanMCPClient(r.db.QueryRowContext(ctx, q, c.ClientID, string(c.Kind), nullableID(c.TenantID), c.Name,
		pq.Array(c.RedirectURIs), c.FetchedAt, c.ExpiresAt), out)
	if errors.Is(err, sql.ErrNoRows) {
		// The client_id exists with another kind: never let one kind of
		// registration overwrite another.
		return nil, fmt.Errorf("%w: client_id already registered differently", shared.ErrConflict)
	}
	if err != nil {
		return nil, fmt.Errorf("upsert mcp client: %w", err)
	}
	return out, nil
}

// GetClientByClientID implements mcpoauth.Repository.
func (r *MCPOAuthRepository) GetClientByClientID(ctx context.Context, clientID string) (*mcpoauth.Client, error) {
	q := `SELECT ` + mcpClientColumns + ` FROM mcp_oauth_clients c WHERE c.client_id = $1`
	out := &mcpoauth.Client{}
	if err := scanMCPClient(r.db.QueryRowContext(ctx, q, clientID), out); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, mcpoauth.ErrNotFound
		}
		return nil, fmt.Errorf("get mcp client: %w", err)
	}
	return out, nil
}

// pendingClient is the snapshot of a metadata document kept on an
// authorization request until a person approves it.
type pendingClient struct {
	ClientID     string     `json:"client_id"`
	Name         string     `json:"name"`
	RedirectURIs []string   `json:"redirect_uris"`
	FetchedAt    *time.Time `json:"fetched_at,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	// Source is where the document came from; absent in requests written
	// before it was recorded.
	Source string `json:"source,omitempty"`
}

// CreateRequest implements mcpoauth.Repository. A pending client is not
// stored in mcp_oauth_clients: its document travels with the request.
func (r *MCPOAuthRepository) CreateRequest(ctx context.Context, req *mcpoauth.AuthRequest) error {
	const q = `
		INSERT INTO mcp_oauth_requests (id, client_ref, pending_client, redirect_uri, state, code_challenge, resource, scopes, status, created_at, expires_at,
			flow, device_code_hash, user_code_hash, poll_interval_seconds, requester_ip, requester_ua)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9, $10, $11, NULLIF($12, ''), NULLIF($13, ''), $14, $15, $16)`
	var ref, snap any
	if req.Client.ID != (shared.ID{}) {
		ref = req.Client.ID.String()
	}
	if req.ClientPending {
		b, err := json.Marshal(pendingClient{
			ClientID: req.Client.ClientID, Name: req.Client.Name, RedirectURIs: req.Client.RedirectURIs,
			FetchedAt: req.Client.FetchedAt, ExpiresAt: req.Client.ExpiresAt, Source: string(req.Document),
		})
		if err != nil {
			return fmt.Errorf("encode pending mcp client: %w", err)
		}
		snap = string(b)
	}
	interval := int(req.PollInterval / time.Second)
	if interval <= 0 {
		interval = int(mcpoauth.DevicePollInterval / time.Second)
	}
	_, err := r.db.ExecContext(ctx, q, req.ID.String(), ref, snap, req.RedirectURI, req.State,
		req.CodeChallenge, req.Resource, pq.Array(scopeStrings(req.Scopes)), req.CreatedAt, req.ExpiresAt,
		flowOrCode(req.Flow), req.DeviceCodeHash, req.UserCodeHash, interval,
		truncate(req.RequesterIP, 45), truncate(req.RequesterUserAgent, 256))
	if err != nil {
		return fmt.Errorf("create mcp authorization request: %w", err)
	}
	return nil
}

const mcpRequestSelect = `SELECT r.id, r.redirect_uri, r.state, r.code_challenge, r.resource, r.scopes, r.status,
	r.user_id, r.tenant_id, r.granted_scopes, r.code_expires_at, r.grant_id, r.full_data, r.reach_follows_person, r.finding_details, r.wide_read, r.ask_first, r.second_factor, r.created_at, r.expires_at, r.pending_client,
	r.flow, r.poll_interval_seconds, r.requester_ip, r.requester_ua,
	c.id, c.client_id, c.kind, c.tenant_id, c.name, c.redirect_uris,
	c.metadata_fetched_at, c.metadata_expires_at, c.blocked_at, c.created_at
	FROM mcp_oauth_requests r LEFT JOIN mcp_oauth_clients c ON c.id = r.client_ref`

func scanMCPRequest(row rowScanner) (*mcpoauth.AuthRequest, error) {
	var (
		req                          mcpoauth.AuthRequest
		id                           string
		status                       string
		scopes, granted              []string
		userID, tenantID, grantID    sql.NullString
		codeExpires                  sql.NullTime
		pending                      []byte
		cid, ctenant, cclient, cname sql.NullString
		ckind                        sql.NullString
		curis                        []string
		cfetched, cexpires, cblocked sql.NullTime
		ccreated                     sql.NullTime
		flow                         string
		interval                     int
		details                      sql.NullTime
	)
	err := row.Scan(&id, &req.RedirectURI, &req.State, &req.CodeChallenge, &req.Resource, pq.Array(&scopes), &status,
		&userID, &tenantID, pq.Array(&granted), &codeExpires, &grantID, &req.FullData, &req.FollowsPerson, &details, &req.WideRead, &req.AskFirst, &req.SecondFactor, &req.CreatedAt, &req.ExpiresAt, &pending,
		&flow, &interval, &req.RequesterIP, &req.RequesterUserAgent,
		&cid, &cclient, &ckind, &ctenant, &cname, pq.Array(&curis),
		&cfetched, &cexpires, &cblocked, &ccreated)
	if err != nil {
		return nil, err
	}
	req.ID = shared.MustIDFromString(id)
	req.FindingDetails = details.Time
	req.Flow = mcpoauth.Flow(flow)
	req.PollInterval = time.Duration(interval) * time.Second
	req.Status = mcpoauth.RequestStatus(status)
	req.Scopes = toScopes(scopes)
	req.GrantedScopes = toScopes(granted)
	req.UserID = idPtr(userID)
	req.TenantID = idPtr(tenantID)
	req.GrantID = idPtr(grantID)
	req.CodeExpiresAt = timePtr(codeExpires)
	if cid.Valid {
		req.Client.ID = shared.MustIDFromString(cid.String)
		req.Client.ClientID = cclient.String
		req.Client.Name = cname.String
		req.Client.RedirectURIs = curis
		req.Client.Kind = mcpoauth.ClientKind(ckind.String)
		req.Client.TenantID = idPtr(ctenant)
		req.Client.FetchedAt = timePtr(cfetched)
		req.Client.ExpiresAt = timePtr(cexpires)
		req.Client.BlockedAt = timePtr(cblocked)
		req.Client.CreatedAt = ccreated.Time
		if req.Client.Kind == mcpoauth.ClientKindMetadataDocument {
			// A request that carries no document used the fresh stored one.
			req.Document = mcpoauth.DocumentPublished
		}
	}
	if len(pending) > 0 {
		// The document fetched for this request is what the redirect URI was
		// checked against; it overlays any older stored copy.
		var p pendingClient
		if err := json.Unmarshal(pending, &p); err != nil {
			return nil, fmt.Errorf("decode pending mcp client: %w", err)
		}
		req.ClientPending = true
		req.Document = mcpoauth.DocumentSource(p.Source)
		req.Client.ClientID = p.ClientID
		req.Client.Name = p.Name
		req.Client.RedirectURIs = p.RedirectURIs
		req.Client.Kind = mcpoauth.ClientKindMetadataDocument
		req.Client.FetchedAt = p.FetchedAt
		req.Client.ExpiresAt = p.ExpiresAt
	}
	return &req, nil
}

// GetRequest implements mcpoauth.Repository.
func (r *MCPOAuthRepository) GetRequest(ctx context.Context, id shared.ID) (*mcpoauth.AuthRequest, error) {
	req, err := scanMCPRequest(r.db.QueryRowContext(ctx, mcpRequestSelect+` WHERE r.id = $1`, id.String()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, mcpoauth.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp authorization request: %w", err)
	}
	return req, nil
}

// ClaimRequest implements mcpoauth.Repository.
func (r *MCPOAuthRepository) ClaimRequest(ctx context.Context, id, userID shared.ID, now time.Time) (*mcpoauth.AuthRequest, error) {
	const q = `
		UPDATE mcp_oauth_requests SET user_id = $2
		 WHERE id = $1 AND status = 'pending' AND expires_at > $3
		   AND (user_id = $2 OR (user_id IS NULL AND flow = 'code'))`
	res, err := r.db.ExecContext(ctx, q, id.String(), userID.String(), now)
	if err != nil {
		return nil, fmt.Errorf("claim mcp authorization request: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, gerr := r.GetRequest(ctx, id); gerr != nil {
			return nil, gerr
		}
		return nil, mcpoauth.ErrRequestState
	}
	return r.GetRequest(ctx, id)
}

// ApproveRequest implements mcpoauth.Repository.
func (r *MCPOAuthRepository) ApproveRequest(ctx context.Context, id, userID, tenantID, clientRef shared.ID, granted []mcpoauth.Scope, allowed mcpoauth.Allowed, secondFactor, codeHash string, codeExpiresAt, now time.Time) error {
	const q = `
		UPDATE mcp_oauth_requests
		   SET status = 'approved', tenant_id = $3, granted_scopes = $4, code_hash = NULLIF($5, ''),
		       code_expires_at = CASE WHEN $5 = '' THEN NULL ELSE $6::timestamptz END,
		       client_ref = $8, pending_client = NULL, reach_follows_person = $9, approved_at = clock_timestamp(),
		       second_factor = $10, finding_details = $11, wide_read = $12, ask_first = $13
		 WHERE id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > $7`
	res, err := r.db.ExecContext(ctx, q, id.String(), userID.String(), tenantID.String(),
		pq.Array(scopeStrings(granted)), codeHash, codeExpiresAt, now, clientRef.String(), allowed.FollowsPerson, secondFactor, detailsTime(allowed.FindingDetails), allowed.WideRead, allowed.AskFirst)
	if err != nil {
		return fmt.Errorf("approve mcp authorization request: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return mcpoauth.ErrRequestState
	}
	return nil
}

// LastWideRead implements mcpoauth.Repository.
func (r *MCPOAuthRepository) LastWideRead(ctx context.Context, tenantID, userID shared.ID, clientID string) (*bool, error) {
	var last *bool
	err := r.db.QueryRowContext(ctx, `
		SELECT g.wide_read
		  FROM mcp_oauth_grants g JOIN mcp_oauth_clients c ON c.id = g.client_ref
		 WHERE g.tenant_id = $1 AND g.user_id = $2 AND c.client_id = $3 AND g.wide_read IS NOT NULL
		 ORDER BY g.created_at DESC, g.id DESC
		 LIMIT 1`, tenantID.String(), userID.String(), clientID).Scan(&last)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the last choice of an mcp consent: %w", err)
	}
	return last, nil
}

// AsksFirstAlready implements mcpoauth.Repository. It is the rule that
// RedeemRequest applies.
func (r *MCPOAuthRepository) AsksFirstAlready(ctx context.Context, tenantID, userID shared.ID, clientID string, now time.Time) (bool, error) {
	var asks bool
	err := r.db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM (
		         SELECT g.ask_first, g.revoked_at IS NULL AND g.expires_at > $4::timestamptz AS live,
		                row_number() OVER (ORDER BY g.created_at DESC, g.id DESC) AS nth
		           FROM mcp_oauth_grants g JOIN mcp_oauth_clients c ON c.id = g.client_ref
		          WHERE g.tenant_id = $1 AND g.user_id = $2 AND c.client_id = $3) before
		        WHERE before.ask_first AND (before.live OR before.nth = 1))`,
		tenantID.String(), userID.String(), clientID, now).Scan(&asks)
	if err != nil {
		return false, fmt.Errorf("read whether an mcp connection asks first: %w", err)
	}
	return asks, nil
}

// DenyRequest implements mcpoauth.Repository.
func (r *MCPOAuthRepository) DenyRequest(ctx context.Context, id, userID shared.ID, now time.Time) error {
	const q = `
		UPDATE mcp_oauth_requests SET status = 'denied'
		 WHERE id = $1 AND user_id = $2 AND status = 'pending' AND expires_at > $3`
	res, err := r.db.ExecContext(ctx, q, id.String(), userID.String(), now)
	if err != nil {
		return fmt.Errorf("deny mcp authorization request: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return mcpoauth.ErrRequestState
	}
	return nil
}

// GetApprovedCode implements mcpoauth.Repository.
func (r *MCPOAuthRepository) GetApprovedCode(ctx context.Context, codeHash string, now time.Time) (*mcpoauth.AuthRequest, error) {
	req, err := scanMCPRequest(r.db.QueryRowContext(ctx, mcpRequestSelect+` WHERE r.code_hash = $1`, codeHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, mcpoauth.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read mcp authorization code: %w", err)
	}
	switch {
	case req.Status == mcpoauth.RequestRedeemed:
		return req, mcpoauth.ErrCodeReused
	case req.Status != mcpoauth.RequestApproved || req.CodeExpiresAt == nil || !now.Before(*req.CodeExpiresAt):
		return nil, mcpoauth.ErrNotFound
	}
	return req, nil
}

// RedeemRequest implements mcpoauth.Repository.
func (r *MCPOAuthRepository) RedeemRequest(ctx context.Context, requestID shared.ID, g *mcpoauth.Grant, tokens ...mcpoauth.Token) (replaced []shared.ID, err error) {
	err = r.db.Transaction(ctx, func(tx *sql.Tx) error {
		const qg = `
			INSERT INTO mcp_oauth_grants (id, tenant_id, user_id, client_ref, resource, scopes, created_at, expires_at, dpop_jkt, reach_follows_person, reach_wide_seen, finding_details, wide_read, flow, approved_at, second_factor, ask_first)
			SELECT $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::text, $6::text[], $7::timestamptz, $8::timestamptz, NULLIF($9::text, ''), $10::boolean, $11::boolean, $14::timestamptz, $15::boolean, $12::text, COALESCE(r.approved_at, r.created_at), r.second_factor,
			       -- It asks when the person ticked that at consent, and an application connected
			       -- again goes on asking: its last connection counts, ended or not, and every live one.
			       CASE WHEN r.ask_first THEN true ELSE (SELECT true FROM (
			          SELECT p.ask_first, p.revoked_at IS NULL AND p.expires_at > $7::timestamptz AS live,
			                 row_number() OVER (ORDER BY p.created_at DESC, p.id DESC) AS nth
			            FROM mcp_oauth_grants p
			           WHERE p.tenant_id = $2::uuid AND p.user_id = $3::uuid AND p.client_ref = $4::uuid) before
			         WHERE before.ask_first AND (before.live OR before.nth = 1) LIMIT 1) END
			  FROM mcp_oauth_requests r WHERE r.id = $13`
		if _, err := tx.ExecContext(ctx, qg, g.ID.String(), g.TenantID.String(), g.UserID.String(), g.Client.ID.String(),
			g.Resource, pq.Array(scopeStrings(g.Scopes)), g.CreatedAt, g.ExpiresAt, g.DPoPJKT, g.FollowsPerson, g.ReachWideSeen, flowOrCode(g.Flow), requestID.String(), detailsTime(g.FindingDetails), g.WideRead); err != nil {
			return fmt.Errorf("insert mcp grant: %w", err)
		}
		// A second presentation waits here for the first, then finds the
		// request taken: its own connection is rolled back.
		//nolint:gosec // G202: approvedBeforeChange is fixed SQL, values bound
		res, err := tx.ExecContext(ctx, `
			UPDATE mcp_oauth_requests r SET status = 'redeemed', grant_id = $2
			  FROM users u
			 WHERE r.id = $1 AND r.status = 'approved' AND r.tenant_id = $3 AND r.user_id = $4 AND u.id = r.user_id
			   AND NOT `+approvedBeforeChange("r"),
			requestID.String(), g.ID.String(), g.TenantID.String(), g.UserID.String())
		if err != nil {
			return fmt.Errorf("redeem mcp authorization request: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return mcpoauth.ErrCodeReused
		}
		if g.Scopes, err = storeAIAgentWorkScope(ctx, tx, g.TenantID, g.ID.String(), slices.Contains(g.Scopes, mcpoauth.ScopeWorkTake)); err != nil {
			return err
		}
		if replaced, err = endSameKeyGrants(ctx, tx, g); err != nil {
			return err
		}
		return insertMCPTokens(ctx, tx, g.CreatedAt, tokens)
	})
	return replaced, err
}

// endSameKeyGrants ends the earlier connections that g takes the place of:
// those of the same person, organization and application whose tokens are
// bound to the key that g proved to hold. Any other may be the application on
// another machine.
func endSameKeyGrants(ctx context.Context, tx *sql.Tx, g *mcpoauth.Grant) ([]shared.ID, error) {
	if g.DPoPJKT == "" {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `
		WITH ended AS (
			UPDATE mcp_oauth_grants SET revoked_at = $6, revoked_reason = $7
			 WHERE tenant_id = $1 AND user_id = $2 AND client_ref = $3 AND dpop_jkt = $4 AND id <> $5 AND revoked_at IS NULL
			RETURNING id
		), tokens AS (
			DELETE FROM mcp_oauth_tokens t USING ended WHERE t.grant_id = ended.id
		)
		SELECT id FROM ended`,
		g.TenantID.String(), g.UserID.String(), g.Client.ID.String(), g.DPoPJKT, g.ID.String(), g.CreatedAt, mcpoauth.RevokedReplaced)
	if err != nil {
		return nil, fmt.Errorf("end replaced mcp grants: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []shared.ID
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("end replaced mcp grants: %w", err)
		}
		ids = append(ids, shared.MustIDFromString(id))
	}
	return ids, rows.Err()
}

// SpendRequest implements mcpoauth.Repository.
func (r *MCPOAuthRepository) SpendRequest(ctx context.Context, tenantID *shared.ID, requestID shared.ID) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE mcp_oauth_requests SET status = 'redeemed'
		 WHERE id = $1 AND status = 'approved' AND tenant_id IS NOT DISTINCT FROM $2::uuid`, requestID.String(), nullableID(tenantID)); err != nil {
		return fmt.Errorf("spend mcp authorization request: %w", err)
	}
	return nil
}

func insertMCPTokens(ctx context.Context, tx *sql.Tx, now time.Time, tokens []mcpoauth.Token) error {
	const q = `INSERT INTO mcp_oauth_tokens (token_hash, grant_id, kind, created_at, expires_at) VALUES ($1, $2, $3, $4, $5)`
	for _, t := range tokens {
		if _, err := tx.ExecContext(ctx, q, t.Hash, t.GrantID.String(), string(t.Kind), now, t.ExpiresAt); err != nil {
			return fmt.Errorf("insert mcp token: %w", err)
		}
	}
	return nil
}

// GetGrantByToken implements mcpoauth.Repository.
func (r *MCPOAuthRepository) GetGrantByToken(ctx context.Context, tokenHash string, kind mcpoauth.TokenKind, now time.Time) (*mcpoauth.Grant, error) {
	// The person's row is joined so that the check of their credentials costs
	// no query of its own.
	q := mcpGrantSelectCols + `, t.used_at, ` + approvedBeforeChange("g") + `
		FROM mcp_oauth_tokens t
		JOIN mcp_oauth_grants g ON g.id = t.grant_id
		JOIN users u ON u.id = g.user_id
		JOIN mcp_oauth_clients c ON c.id = g.client_ref
		WHERE t.token_hash = $1 AND t.kind = $2 AND t.expires_at > $3`
	g, used, err := scanMCPGrantWithUse(r.db.QueryRowContext(ctx, q, tokenHash, string(kind), now))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, mcpoauth.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get mcp grant by token: %w", err)
	}
	if used {
		return g, mcpoauth.ErrRefreshReused
	}
	return g, nil
}

// approvedBeforeChange is true when the approval in the row alias (a request
// or a grant) is older than the last change of its person's credentials (u).
func approvedBeforeChange(alias string) string {
	return `COALESCE(COALESCE(` + alias + `.approved_at, ` + alias + `.created_at) <= u.credentials_changed_at, false)`
}

// usableGrant is true while the grant in the row alias has a token its
// application can still present. A grant without one can never be used again,
// so lists and counts leave it out until the purge removes it. now is the
// placeholder of the current time.
func usableGrant(alias, now string) string {
	return `EXISTS (SELECT 1 FROM mcp_oauth_tokens t WHERE t.grant_id = ` + alias + `.id AND t.used_at IS NULL AND t.expires_at > ` + now + `)`
}

const mcpGrantSelectCols = `SELECT g.id, g.tenant_id, g.user_id, g.resource, g.scopes, g.created_at, g.last_used_at,
	COALESCE(g.last_used_ip, ''), g.expires_at, g.revoked_at, COALESCE(g.revoked_reason, ''), COALESCE(g.dpop_jkt, ''), g.full_data, g.reach_follows_person, g.reach_wide_seen, g.finding_details, g.wide_read, g.flow, g.second_factor, g.ask_first, ` + mcpClientColumns

func scanMCPGrantWithUse(row rowScanner) (*mcpoauth.Grant, bool, error) {
	var (
		g                            mcpoauth.Grant
		id, tenantID, userID         string
		scopes                       []string
		lastUsed, revoked, used      sql.NullTime
		cid, ctenant                 sql.NullString
		ckind, flow                  string
		cfetched, cexpires, cblocked sql.NullTime
		details                      sql.NullTime
	)
	if err := row.Scan(&id, &tenantID, &userID, &g.Resource, pq.Array(&scopes), &g.CreatedAt, &lastUsed,
		&g.LastUsedIP, &g.ExpiresAt, &revoked, &g.RevokedReason, &g.DPoPJKT, &g.FullData, &g.FollowsPerson, &g.ReachWideSeen, &details, &g.WideRead, &flow, &g.SecondFactor, &g.AskFirst,
		&cid, &g.Client.ClientID, &ckind, &ctenant, &g.Client.Name, pq.Array(&g.Client.RedirectURIs),
		&cfetched, &cexpires, &cblocked, &g.Client.CreatedAt, &used, &g.Superseded); err != nil {
		return nil, false, err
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
	return &g, used.Valid, nil
}

// RotateRefresh implements mcpoauth.Repository.
func (r *MCPOAuthRepository) RotateRefresh(ctx context.Context, tenantID shared.ID, oldHash string, scopes []mcpoauth.Scope, now time.Time, tokens ...mcpoauth.Token) (stored []mcpoauth.Scope, err error) {
	err = r.db.Transaction(ctx, func(tx *sql.Tx) error {
		var grantID string
		err := tx.QueryRowContext(ctx, `
			UPDATE mcp_oauth_tokens SET used_at = $2
			 WHERE token_hash = $1 AND kind = 'refresh' AND used_at IS NULL AND expires_at > $2
			RETURNING grant_id`, oldHash, now).Scan(&grantID)
		if errors.Is(err, sql.ErrNoRows) {
			return mcpoauth.ErrRefreshReused
		}
		if err != nil {
			return fmt.Errorf("rotate mcp refresh token: %w", err)
		}
		if scopes != nil {
			var had bool
			if err := tx.QueryRowContext(ctx, `SELECT $3 = ANY(scopes) FROM mcp_oauth_grants WHERE id = $1 AND tenant_id = $2 FOR UPDATE`,
				grantID, tenantID.String(), string(mcpoauth.ScopeWorkTake)).Scan(&had); err != nil {
				return fmt.Errorf("read mcp grant: %w", err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE mcp_oauth_grants SET scopes = $2 WHERE id = $1 AND tenant_id = $3`,
				grantID, pq.Array(scopeStrings(scopes)), tenantID.String()); err != nil {
				return fmt.Errorf("narrow mcp grant: %w", err)
			}
			if stored, err = storeAIAgentWorkScope(ctx, tx, tenantID, grantID, had); err != nil {
				return err
			}
		}
		return insertMCPTokens(ctx, tx, now, tokens)
	})
	return stored, err
}

// RevokeGrant implements mcpoauth.Repository.
func (r *MCPOAuthRepository) RevokeGrant(ctx context.Context, tenantID, grantID shared.ID, reason string, now time.Time) error {
	return r.db.Transaction(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `
			UPDATE mcp_oauth_grants SET revoked_at = $2, revoked_reason = $3
			 WHERE id = $1 AND tenant_id = $4 AND revoked_at IS NULL`, grantID.String(), now, reason, tenantID.String()); err != nil {
			return fmt.Errorf("revoke mcp grant: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM mcp_oauth_tokens t USING mcp_oauth_grants g
			 WHERE t.grant_id = g.id AND g.id = $1 AND g.tenant_id = $2`, grantID.String(), tenantID.String()); err != nil {
			return fmt.Errorf("delete mcp grant tokens: %w", err)
		}
		return nil
	})
}

// RevokeGrantsByUser implements mcpoauth.Repository. The user id is the only
// filter: the revocation is deliberately tenant-agnostic for that one user.
func (r *MCPOAuthRepository) RevokeGrantsByUser(ctx context.Context, userID shared.ID, reason string, now time.Time) (int, error) {
	var n int
	err := r.db.Transaction(ctx, func(tx *sql.Tx) error {
		// First, so that a redemption under way finds it.
		if err := markCredentialsChanged(ctx, tx, userID); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `
			UPDATE mcp_oauth_grants SET revoked_at = $2, revoked_reason = $3
			 WHERE user_id = $1 AND revoked_at IS NULL`, userID.String(), now, reason)
		if err != nil {
			return fmt.Errorf("revoke user mcp grants: %w", err)
		}
		cnt, _ := res.RowsAffected()
		n = int(cnt)
		if _, err := tx.ExecContext(ctx, `
			DELETE FROM mcp_oauth_tokens t USING mcp_oauth_grants g
			 WHERE t.grant_id = g.id AND g.user_id = $1`, userID.String()); err != nil {
			return fmt.Errorf("delete user mcp grant tokens: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE mcp_oauth_requests SET status = 'denied'
			 WHERE user_id = $1 AND status IN ('pending', 'approved')`, userID.String()); err != nil {
			return fmt.Errorf("cancel user mcp requests: %w", err)
		}
		return nil
	})
	return n, err
}

// SetGrantScoped implements mcpoauth.Repository. Tokens stay: they carry no
// data scope of their own, the next request resolves it from the grant.
func (r *MCPOAuthRepository) SetGrantScoped(ctx context.Context, tenantID, grantID shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE mcp_oauth_grants SET full_data = false, reach_follows_person = false, reach_wide_seen = false
		 WHERE id = $1 AND tenant_id = $2 AND (full_data OR reach_follows_person) AND revoked_at IS NULL`, grantID.String(), tenantID.String())
	if err != nil {
		return false, fmt.Errorf("scope mcp grant: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SetGrantFollowsPerson implements mcpoauth.Repository. full_data stays
// false: an older server then reads the connection as the narrower one.
func (r *MCPOAuthRepository) SetGrantFollowsPerson(ctx context.Context, tenantID, grantID shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE mcp_oauth_grants SET reach_follows_person = true, reach_wide_seen = true
		 WHERE id = $1 AND tenant_id = $2 AND NOT reach_follows_person AND revoked_at IS NULL`, grantID.String(), tenantID.String())
	if err != nil {
		return false, fmt.Errorf("widen mcp grant: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SetGrantReachWideSeen implements mcpoauth.Repository.
func (r *MCPOAuthRepository) SetGrantReachWideSeen(ctx context.Context, tenantID, grantID shared.ID, wide bool) error {
	if _, err := r.db.ExecContext(ctx, `
		UPDATE mcp_oauth_grants SET reach_wide_seen = $3 WHERE id = $1 AND tenant_id = $2`,
		grantID.String(), tenantID.String(), wide); err != nil {
		return fmt.Errorf("record mcp grant reach: %w", err)
	}
	return nil
}

// StopGrantDetails implements mcpoauth.Repository.
func (r *MCPOAuthRepository) StopGrantDetails(ctx context.Context, tenantID, grantID shared.ID) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE mcp_oauth_grants SET finding_details = NULL
		 WHERE id = $1 AND tenant_id = $2 AND finding_details IS NOT NULL AND revoked_at IS NULL`, grantID.String(), tenantID.String())
	if err != nil {
		return false, fmt.Errorf("stop details of mcp grant: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func detailsTime(t time.Time) sql.NullTime {
	return sql.NullTime{Time: t.Truncate(time.Microsecond), Valid: !t.IsZero()}
}

// SetGrantAskFirst implements mcpoauth.Repository.
func (r *MCPOAuthRepository) SetGrantAskFirst(ctx context.Context, tenantID, userID, grantID shared.ID, ask bool, now time.Time) (bool, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE mcp_oauth_grants SET ask_first = $4
		 WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL AND expires_at > $5
		   AND ask_first IS DISTINCT FROM $4`, grantID.String(), tenantID.String(), userID.String(), ask, now)
	if err != nil {
		return false, fmt.Errorf("set mcp grant ask first: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// TouchGrant implements mcpoauth.Repository. At most one write a minute per
// grant: last use is shown to people, not used for decisions.
func (r *MCPOAuthRepository) TouchGrant(ctx context.Context, tenantID, grantID shared.ID, ip string, now time.Time) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE mcp_oauth_grants SET last_used_at = $2, last_used_ip = NULLIF($3, '')
		 WHERE id = $1 AND tenant_id = $5 AND (last_used_at IS NULL OR last_used_at < $4)`,
		grantID.String(), now, truncate(ip, 45), now.Add(-time.Minute), tenantID.String())
	if err != nil {
		return fmt.Errorf("touch mcp grant: %w", err)
	}
	return nil
}

func scopeStrings(scopes []mcpoauth.Scope) []string {
	out := make([]string, len(scopes))
	for i, s := range scopes {
		out[i] = string(s)
	}
	return out
}

func toScopes(in []string) []mcpoauth.Scope {
	out := make([]mcpoauth.Scope, len(in))
	for i, s := range in {
		out[i] = mcpoauth.Scope(s)
	}
	return out
}

func idPtr(s sql.NullString) *shared.ID {
	if !s.Valid || s.String == "" {
		return nil
	}
	id, err := shared.IDFromString(s.String)
	if err != nil {
		return nil
	}
	return &id
}

func timePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// MemberNames implements mcpoauth.Repository.
func (r *MCPOAuthRepository) MemberNames(ctx context.Context, tenantID shared.ID) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT u.name FROM tenant_members tm JOIN users u ON u.id = tm.user_id
		WHERE tm.tenant_id = $1 AND tm.status = 'active' AND u.erased_at IS NULL AND u.name <> ''`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list member names: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan member name: %w", err)
		}
		out = append(out, name)
	}
	return out, rows.Err()
}
