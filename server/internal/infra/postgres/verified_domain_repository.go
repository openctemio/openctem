package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/rolekey"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/verifieddomain"
)

// VerifiedDomainRepository implements verifieddomain.Repository.
type VerifiedDomainRepository struct {
	db *DB
}

// NewVerifiedDomainRepository creates a new repository.
func NewVerifiedDomainRepository(db *DB) *VerifiedDomainRepository {
	return &VerifiedDomainRepository{db: db}
}

var _ verifieddomain.Repository = (*VerifiedDomainRepository)(nil)

const vdSelectFields = `
	id, tenant_id, domain, verification_token, status,
	verified_at, last_checked_at, created_at, updated_at, purpose,
	lapsed_at, claim_conflict, jit_enabled, jit_role,
	join_policy, join_role, discoverable, sso_required, block_new_workspaces,
	include_subdomains, capture_notified_at
`

func (r *VerifiedDomainRepository) Create(ctx context.Context, d *verifieddomain.VerifiedDomain) error {
	query := `
		INSERT INTO verified_domains (
			id, tenant_id, domain, verification_token, status,
			verified_at, last_checked_at, created_at, updated_at, purpose,
			lapsed_at, claim_conflict, jit_enabled, jit_role,
			join_policy, join_role, discoverable, sso_required, block_new_workspaces,
			include_subdomains, capture_notified_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
			$15, $16, $17, $18, $19, $20, $21)
	`
	sp := d.SignupPolicy()
	_, err := r.db.ExecContext(ctx, query,
		d.ID(), d.TenantID(), d.Domain(), d.VerificationToken(), string(d.Status()),
		nullTimePtr(d.VerifiedAt()), nullTimePtr(d.LastCheckedAt()),
		d.CreatedAt(), d.UpdatedAt(), string(d.Purpose()),
		nullTimePtr(d.LapsedAt()), d.ClaimConflict(), jitEnabled(d), nullString(jitRole(d)),
		string(sp.Join), sp.JoinRole, sp.Discoverable, sp.SSORequired, sp.BlockNewWorkspaces,
		sp.IncludeSubdomains, nullTimePtr(d.CaptureNotifiedAt()),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return verifieddomain.ErrAlreadyExists
		}
		return fmt.Errorf("create verified domain: %w", err)
	}
	return nil
}

func (r *VerifiedDomainRepository) Update(ctx context.Context, d *verifieddomain.VerifiedDomain) error {
	query := `
		UPDATE verified_domains SET
			status = $3, verified_at = $4, last_checked_at = $5, updated_at = $6, purpose = $7,
			lapsed_at = $8, claim_conflict = $9, jit_enabled = $10, jit_role = $11,
			join_policy = $12, join_role = $13, discoverable = $14, sso_required = $15,
			block_new_workspaces = $16, include_subdomains = $17, capture_notified_at = $18
		WHERE id = $1 AND tenant_id = $2
	`
	sp := d.SignupPolicy()
	result, err := r.db.ExecContext(ctx, query,
		d.ID(), d.TenantID(), string(d.Status()),
		nullTimePtr(d.VerifiedAt()), nullTimePtr(d.LastCheckedAt()), d.UpdatedAt(), string(d.Purpose()),
		nullTimePtr(d.LapsedAt()), d.ClaimConflict(), jitEnabled(d), nullString(jitRole(d)),
		string(sp.Join), sp.JoinRole, sp.Discoverable, sp.SSORequired, sp.BlockNewWorkspaces,
		sp.IncludeSubdomains, nullTimePtr(d.CaptureNotifiedAt()),
	)
	if err != nil {
		// uq_verified_domains_sso_claim: another organization verified the
		// same SSO domain first (a concurrent claim).
		if isUniqueViolation(err) {
			return verifieddomain.ErrDomainClaimed
		}
		return fmt.Errorf("update verified domain: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rows == 0 {
		return verifieddomain.ErrNotFound
	}
	return nil
}

func (r *VerifiedDomainRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	result, err := r.db.ExecContext(ctx,
		"DELETE FROM verified_domains WHERE id = $1 AND tenant_id = $2", id, tenantID)
	if err != nil {
		return fmt.Errorf("delete verified domain: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rows == 0 {
		return verifieddomain.ErrNotFound
	}
	return nil
}

func (r *VerifiedDomainRepository) GetByID(ctx context.Context, tenantID, id shared.ID) (*verifieddomain.VerifiedDomain, error) {
	query := fmt.Sprintf("SELECT %s FROM verified_domains WHERE id = $1 AND tenant_id = $2", vdSelectFields)
	return r.scanVD(r.db.QueryRowContext(ctx, query, id, tenantID))
}

func (r *VerifiedDomainRepository) GetByTenantAndDomain(ctx context.Context, tenantID shared.ID, domain string) (*verifieddomain.VerifiedDomain, error) {
	query := fmt.Sprintf("SELECT %s FROM verified_domains WHERE tenant_id = $1 AND domain = $2", vdSelectFields)
	return r.scanVD(r.db.QueryRowContext(ctx, query, tenantID, domain))
}

func (r *VerifiedDomainRepository) ListByTenant(ctx context.Context, tenantID shared.ID) ([]*verifieddomain.VerifiedDomain, error) {
	query := fmt.Sprintf("SELECT %s FROM verified_domains WHERE tenant_id = $1 ORDER BY created_at ASC", vdSelectFields)
	rows, err := r.db.QueryContext(ctx, query, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list verified domains: %w", err)
	}
	defer rows.Close()
	return r.scanRows(rows)
}

func (r *VerifiedDomainRepository) ListDueForRecheck(ctx context.Context, checkedBefore time.Time, limit int) ([]*verifieddomain.VerifiedDomain, error) {
	if limit <= 0 {
		limit = 100
	}
	query := fmt.Sprintf(`
		SELECT %s FROM verified_domains
		WHERE status = $1 AND (last_checked_at IS NULL OR last_checked_at < $2)
		ORDER BY last_checked_at ASC NULLS FIRST
		LIMIT $3
	`, vdSelectFields)
	rows, err := r.db.QueryContext(ctx, query, string(verifieddomain.StatusVerified), checkedBefore, limit)
	if err != nil {
		return nil, fmt.Errorf("list verified domains due for recheck: %w", err)
	}
	defer rows.Close()
	return r.scanRows(rows)
}

// ListSSOClaims returns every organization's SSO-purpose rows for a domain.
// Cross-tenant by design (a claim is platform-wide); see the interface.
func (r *VerifiedDomainRepository) ListSSOClaims(ctx context.Context, domain string) ([]*verifieddomain.VerifiedDomain, error) {
	query := fmt.Sprintf(`
		SELECT %s FROM verified_domains
		WHERE domain = $1 AND purpose = $2
		ORDER BY created_at ASC
		LIMIT 100
	`, vdSelectFields)
	rows, err := r.db.QueryContext(ctx, query, domain, string(verifieddomain.PurposeSSO))
	if err != nil {
		return nil, fmt.Errorf("list sso claims: %w", err)
	}
	defer rows.Close()
	return r.scanRows(rows)
}

// ListVerifiedGovernmentDomains returns every organization's verified domain
// the government and military rule may cover (scopedom.GovernmentDomainSQLPattern,
// checked again by the caller), as exceptions for that organization. It reads
// across tenants on purpose: the scope guardrails' policy is platform-wide and
// is never returned to a client. At most 10,000 rows.
func (r *VerifiedDomainRepository) ListVerifiedGovernmentDomains(ctx context.Context) ([]scopedom.NameException, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT tenant_id, domain FROM verified_domains
		WHERE status = $1 AND domain ~ $2
		ORDER BY tenant_id, domain
		LIMIT 10000`, string(verifieddomain.StatusVerified), scopedom.GovernmentDomainSQLPattern())
	if err != nil {
		return nil, fmt.Errorf("list verified government domains: %w", err)
	}
	defer rows.Close()
	var out []scopedom.NameException
	for rows.Next() {
		var tenantID, domain string
		if err := rows.Scan(&tenantID, &domain); err != nil {
			return nil, fmt.Errorf("scan verified government domain: %w", err)
		}
		id, err := shared.IDFromString(tenantID)
		if err != nil {
			continue
		}
		out = append(out, scopedom.NameException{TenantID: id, Name: domain})
	}
	return out, rows.Err()
}

func (r *VerifiedDomainRepository) scanRows(rows *sql.Rows) ([]*verifieddomain.VerifiedDomain, error) {
	var result []*verifieddomain.VerifiedDomain
	for rows.Next() {
		vd, err := r.scanVD(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, vd)
	}
	return result, rows.Err()
}

// scanVD scans a single row via the shared rowScanner interface (works for both
// *sql.Row and *sql.Rows).
func (r *VerifiedDomainRepository) scanVD(scanner rowScanner) (*verifieddomain.VerifiedDomain, error) {
	var (
		id, tenantID          string
		domain, token, status string
		verifiedAt, checkedAt sql.NullTime
		createdAt, updatedAt  time.Time
		purpose               string
		lapsedAt              sql.NullTime
		claimConflict         bool
		jitOn                 bool
		jitRoleCol            sql.NullString
		sp                    verifieddomain.SignupPolicy
		joinPolicy            string
		captureNotified       sql.NullTime
	)
	err := scanner.Scan(
		&id, &tenantID, &domain, &token, &status,
		&verifiedAt, &checkedAt, &createdAt, &updatedAt, &purpose,
		&lapsedAt, &claimConflict, &jitOn, &jitRoleCol,
		&joinPolicy, rolekey.Into(&sp.JoinRole), &sp.Discoverable, &sp.SSORequired, &sp.BlockNewWorkspaces,
		&sp.IncludeSubdomains, &captureNotified,
	)
	sp.Join = verifieddomain.JoinPolicy(joinPolicy)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, verifieddomain.ErrNotFound
		}
		return nil, fmt.Errorf("scan verified domain: %w", err)
	}

	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, fmt.Errorf("parse tenant id: %w", err)
	}
	vid, err := shared.IDFromString(id)
	if err != nil {
		return nil, fmt.Errorf("parse id: %w", err)
	}

	return verifieddomain.Reconstruct(
		vid, tid, domain, token, verifieddomain.Status(status),
		nullTimeValue(verifiedAt), nullTimeValue(checkedAt),
		createdAt, updatedAt,
	).WithPurpose(verifieddomain.Purpose(purpose)).
		WithClaimState(nullTimeValue(lapsedAt), claimConflict).
		WithJIT(jitOn, rolekey.Stored(jitRoleCol.String)).
		WithSignupPolicy(sp, nullTimeValue(captureNotified)), nil
}

func jitEnabled(d *verifieddomain.VerifiedDomain) bool {
	on, _ := d.JIT()
	return on
}

func jitRole(d *verifieddomain.VerifiedDomain) string {
	_, role := d.JIT()
	return role
}
