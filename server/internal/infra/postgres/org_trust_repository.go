package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/orgtrust"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// OrgTrustRepository stores trusts between organizations (tenant_trusts).
// Every query names the asking organization as host or home.
type OrgTrustRepository struct {
	db *DB
}

// NewOrgTrustRepository creates an OrgTrustRepository.
func NewOrgTrustRepository(db *DB) *OrgTrustRepository { return &OrgTrustRepository{db: db} }

var _ orgtrust.Repository = (*OrgTrustRepository)(nil)

const orgTrustColumns = `id, host_tenant_id, home_tenant_id, home_domain, status, max_role, accept_home_sso,
	require_mfa_evidence, home_attests_mfa, allow_api_keys, default_expiry_days,
	requested_by, accepted_by, created_at, updated_at, accepted_at`

// trustRequestLogRetention is how long tenant_trust_request_log rows are
// kept: longer than both the daily window and the quiet period.
const trustRequestLogRetention = 30 * 24 * time.Hour

// CreateRequest stores a new trust request (see orgtrust.Repository). The
// same statements run whether or not the domain has a home, so the request's
// path does not depend on it.
func (r *OrgTrustRepository) CreateRequest(ctx context.Context, t *orgtrust.Trust, limits orgtrust.RequestLimits) (orgtrust.RequestOutcome, error) {
	var out orgtrust.RequestOutcome
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return out, fmt.Errorf("create trust: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	host := t.HostTenantID.String()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('openctem.tenant_trusts.request:' || $1::text))`, host); err != nil {
		return out, fmt.Errorf("lock trust requests: %w", err)
	}
	now := time.Now().UTC()

	var today int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM tenant_trust_request_log
		WHERE host_tenant_id = $1 AND created_at > $2`, host, now.Add(-24*time.Hour)).Scan(&today); err != nil {
		return out, fmt.Errorf("count trust requests: %w", err)
	}
	if limits.PerDay > 0 && today >= limits.PerDay {
		return out, orgtrust.ErrDailyLimit
	}
	var held int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM tenant_trusts
		WHERE host_tenant_id = $1 OR home_tenant_id = $1`, host).Scan(&held); err != nil {
		return out, fmt.Errorf("count trusts: %w", err)
	}
	if limits.MaxTrusts > 0 && held >= limits.MaxTrusts {
		return out, orgtrust.ErrTooMany
	}
	var asked bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_trusts
		WHERE host_tenant_id = $1 AND home_domain = $2)`, host, t.HomeDomain).Scan(&asked); err != nil {
		return out, fmt.Errorf("check trust domain: %w", err)
	}
	if asked {
		return out, orgtrust.ErrExists
	}
	// A second domain of a home the host already has a trust with: keep the
	// request for the host only, so the answer does not tell the host that
	// both domains belong to one organization.
	var paired bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_trusts
		WHERE host_tenant_id = $1 AND home_tenant_id = $2)`, host, nullIDValue(t.HomeTenantID)).Scan(&paired); err != nil {
		return out, fmt.Errorf("check trust pair: %w", err)
	}
	if paired {
		t.HomeTenantID = shared.ID{}
	}
	var toldRecently bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM tenant_trust_request_log
		WHERE host_tenant_id = $1 AND home_tenant_id = $2 AND notified AND created_at > $3)`,
		host, nullIDValue(t.HomeTenantID), now.Add(-limits.QuietPeriod)).Scan(&toldRecently); err != nil {
		return out, fmt.Errorf("check trust notices: %w", err)
	}
	out.NotifyHome = t.HasHome() && !toldRecently

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO tenant_trusts (`+orgTrustColumns+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
		t.ID.String(), host, nullIDValue(t.HomeTenantID), nullString(t.HomeDomain), string(t.Status),
		string(t.Settings.MaxRole), t.Settings.AcceptHomeSSO, t.Settings.RequireMFAEvidence,
		t.HomeAttestsMFA, t.Settings.AllowAPIKeys, nullIntPtr(t.Settings.DefaultExpiryDays),
		nullID(t.RequestedBy), nullID(t.AcceptedBy), t.CreatedAt, t.UpdatedAt, nullTime(t.AcceptedAt)); err != nil {
		if isUniqueViolation(err) {
			return orgtrust.RequestOutcome{}, orgtrust.ErrExists
		}
		return orgtrust.RequestOutcome{}, fmt.Errorf("create trust: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO tenant_trust_request_log (host_tenant_id, home_tenant_id, notified, created_at)
		VALUES ($1, $2, $3, $4)`, host, nullIDValue(t.HomeTenantID), out.NotifyHome, now); err != nil {
		return orgtrust.RequestOutcome{}, fmt.Errorf("record trust request: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM tenant_trust_request_log
		WHERE host_tenant_id = $1 AND created_at < $2`, host, now.Add(-trustRequestLogRetention)); err != nil {
		return orgtrust.RequestOutcome{}, fmt.Errorf("prune trust requests: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return orgtrust.RequestOutcome{}, fmt.Errorf("create trust: %w", err)
	}
	return out, nil
}

// Accept marks a requested trust active. The status is part of the WHERE
// clause, so it is a compare-and-set: a second accept, or an accept after a
// revoke, changes nothing and answers ErrNotRequested (ErrNotFound when the
// trust is gone). Only the acceptance columns are written; the host's
// settings are never touched.
func (r *OrgTrustRepository) Accept(ctx context.Context, t *orgtrust.Trust) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE tenant_trusts
		SET status = 'active', home_attests_mfa = $4, accepted_by = $5, accepted_at = $6, updated_at = $7
		WHERE id = $1 AND host_tenant_id = $2 AND home_tenant_id = $3 AND status = 'requested'`,
		t.ID.String(), t.HostTenantID.String(), t.HomeTenantID.String(),
		t.HomeAttestsMFA, nullID(t.AcceptedBy), nullTime(t.AcceptedAt), t.UpdatedAt)
	if err != nil {
		return fmt.Errorf("accept trust: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if r.exists(ctx, t) {
			return orgtrust.ErrNotRequested
		}
		return orgtrust.ErrNotFound
	}
	return nil
}

// Decline detaches a requested trust from its home (see orgtrust.Repository).
// updated_at stays as it was: the host's view of its request does not change,
// and a settings edit the host started before the decline still applies.
func (r *OrgTrustRepository) Decline(ctx context.Context, home, id shared.ID) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE tenant_trusts SET home_tenant_id = NULL
		WHERE id = $1 AND home_tenant_id = $2 AND status = 'requested' AND home_domain IS NOT NULL`,
		id.String(), home.String())
	if err != nil {
		return fmt.Errorf("decline trust: %w", err)
	}
	if n, _ := res.RowsAffected(); n > 0 {
		return nil
	}
	res, err = r.db.ExecContext(ctx, `
		DELETE FROM tenant_trusts
		WHERE id = $1 AND home_tenant_id = $2 AND status = 'requested' AND home_domain IS NULL`,
		id.String(), home.String())
	if err != nil {
		return fmt.Errorf("decline trust: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return orgtrust.ErrNotFound
	}
	return nil
}

// UpdateSettings writes the host's settings columns only, and only if the row
// still has the updated_at the caller read; a concurrent accept (which moves
// updated_at) or edit makes it ErrStale instead of being overwritten. Status,
// acceptance and the home's MFA statement are never written here. The row is
// matched by id and host only: whether the home declined meanwhile (which
// detaches it and keeps updated_at) must not change the host's answer.
func (r *OrgTrustRepository) UpdateSettings(ctx context.Context, t *orgtrust.Trust, expectedUpdatedAt time.Time) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE tenant_trusts
		SET max_role = $3, accept_home_sso = $4, require_mfa_evidence = $5, allow_api_keys = $6,
		    default_expiry_days = $7, updated_at = $8
		WHERE id = $1 AND host_tenant_id = $2 AND updated_at = $9`,
		t.ID.String(), t.HostTenantID.String(),
		string(t.Settings.MaxRole), t.Settings.AcceptHomeSSO, t.Settings.RequireMFAEvidence,
		t.Settings.AllowAPIKeys, nullIntPtr(t.Settings.DefaultExpiryDays), t.UpdatedAt, expectedUpdatedAt)
	if err != nil {
		return fmt.Errorf("update trust settings: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if r.hostHas(ctx, t) {
			return orgtrust.ErrStale
		}
		return orgtrust.ErrNotFound
	}
	return nil
}

// exists reports whether the trust row is still there for its host and home
// (accept: the home is the caller).
func (r *OrgTrustRepository) exists(ctx context.Context, t *orgtrust.Trust) bool {
	var one int
	err := r.db.QueryRowContext(ctx, `SELECT 1 FROM tenant_trusts WHERE id = $1 AND host_tenant_id = $2 AND home_tenant_id = $3`,
		t.ID.String(), t.HostTenantID.String(), t.HomeTenantID.String()).Scan(&one)
	return err == nil
}

// hostHas reports whether the host still has the trust row, whatever its home.
func (r *OrgTrustRepository) hostHas(ctx context.Context, t *orgtrust.Trust) bool {
	var one int
	err := r.db.QueryRowContext(ctx, `SELECT 1 FROM tenant_trusts WHERE id = $1 AND host_tenant_id = $2`,
		t.ID.String(), t.HostTenantID.String()).Scan(&one)
	return err == nil
}

// GetForTenant returns the trust when tenantID is its host or home.
func (r *OrgTrustRepository) GetForTenant(ctx context.Context, tenantID, id shared.ID) (*orgtrust.Trust, error) {
	return r.one(ctx, `SELECT `+orgTrustColumns+` FROM tenant_trusts
		WHERE id = $1 AND (host_tenant_id = $2 OR home_tenant_id = $2)`, id.String(), tenantID.String())
}

// GetPair returns host → home.
func (r *OrgTrustRepository) GetPair(ctx context.Context, host, home shared.ID) (*orgtrust.Trust, error) {
	return r.one(ctx, `SELECT `+orgTrustColumns+` FROM tenant_trusts
		WHERE host_tenant_id = $1 AND home_tenant_id = $2`, host.String(), home.String())
}

// ListForTenant returns the trusts tenantID is host or home of.
func (r *OrgTrustRepository) ListForTenant(ctx context.Context, tenantID shared.ID) ([]*orgtrust.Trust, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+orgTrustColumns+` FROM tenant_trusts
		WHERE host_tenant_id = $1 OR home_tenant_id = $1
		ORDER BY created_at DESC
		LIMIT 500`, tenantID.String())
	if err != nil {
		return nil, fmt.Errorf("list trusts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*orgtrust.Trust
	for rows.Next() {
		t, err := scanOrgTrust(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Delete removes the trust when tenantID is its host or home.
func (r *OrgTrustRepository) Delete(ctx context.Context, tenantID, id shared.ID) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM tenant_trusts
		WHERE id = $1 AND (host_tenant_id = $2 OR home_tenant_id = $2)`, id.String(), tenantID.String())
	if err != nil {
		return fmt.Errorf("delete trust: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return orgtrust.ErrNotFound
	}
	return nil
}

func (r *OrgTrustRepository) one(ctx context.Context, q string, args ...any) (*orgtrust.Trust, error) {
	t, err := scanOrgTrust(r.db.QueryRowContext(ctx, q, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, orgtrust.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get trust: %w", err)
	}
	return t, nil
}

func scanOrgTrust(s interface{ Scan(dest ...any) error }) (*orgtrust.Trust, error) {
	var (
		id, host, status, maxRole      string
		home, homeDomain               sql.NullString
		acceptSSO, requireMFA, attests bool
		allowKeys                      bool
		expiryDays                     sql.NullInt64
		requestedBy, acceptedBy        sql.NullString
		createdAt, updatedAt           time.Time
		acceptedAt                     sql.NullTime
	)
	if err := s.Scan(&id, &host, &home, &homeDomain, &status, &maxRole, &acceptSSO, &requireMFA, &attests, &allowKeys,
		&expiryDays, &requestedBy, &acceptedBy, &createdAt, &updatedAt, &acceptedAt); err != nil {
		return nil, err
	}
	t := &orgtrust.Trust{
		ID: shared.MustIDFromString(id), HostTenantID: shared.MustIDFromString(host),
		HomeDomain: nullStringValue(homeDomain), Status: orgtrust.Status(status),
		Settings: orgtrust.Settings{MaxRole: orgtrust.MaxRole(maxRole), AcceptHomeSSO: acceptSSO,
			RequireMFAEvidence: requireMFA, AllowAPIKeys: allowKeys},
		HomeAttestsMFA: attests, CreatedAt: createdAt, UpdatedAt: updatedAt, AcceptedAt: nullTimeValue(acceptedAt),
	}
	if home.Valid {
		t.HomeTenantID = shared.MustIDFromString(home.String)
	}
	if expiryDays.Valid {
		d := int(expiryDays.Int64)
		t.Settings.DefaultExpiryDays = &d
	}
	if requestedBy.Valid {
		v := shared.MustIDFromString(requestedBy.String)
		t.RequestedBy = &v
	}
	if acceptedBy.Valid {
		v := shared.MustIDFromString(acceptedBy.String)
		t.AcceptedBy = &v
	}
	return t, nil
}
