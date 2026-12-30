package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/openctemio/openctem/server/pkg/domain/attackerprofile"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/sqlnull"
)

// AttackerProfileRepository stores attacker profiles. Every statement
// filters on the caller's tenant.
type AttackerProfileRepository struct {
	db *DB
}

// NewAttackerProfileRepository creates the repository.
func NewAttackerProfileRepository(db *DB) *AttackerProfileRepository {
	return &AttackerProfileRepository{db: db}
}

var _ attackerprofile.Repository = (*AttackerProfileRepository)(nil)

// attackerProfileColumns is the column list ScanAttackerProfile reads.
const attackerProfileColumns = `id, name, profile_type, description, capabilities, assumptions,
	is_default, created_by, created_at, updated_at`

// List returns one page of the tenant's profiles and the tenant's total.
func (r *AttackerProfileRepository) List(ctx context.Context, tenantID shared.ID, limit, offset int) ([]attackerprofile.Record, int64, error) {
	var total int64
	if err := r.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM attacker_profiles WHERE tenant_id = $1", tenantID.String(),
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count attacker profiles: %w", err)
	}
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+attackerProfileColumns+`
		   FROM attacker_profiles
		  WHERE tenant_id = $1
		  ORDER BY is_default DESC, created_at DESC, id DESC
		  LIMIT $2 OFFSET $3`,
		tenantID.String(), limit, offset,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("list attacker profiles: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	items := make([]attackerprofile.Record, 0, min(max(limit, 0), 100))
	for rows.Next() {
		p, err := ScanAttackerProfile(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan attacker profile: %w", err)
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("attacker profile rows: %w", err)
	}
	return items, total, nil
}

// Get returns one of the tenant's profiles.
func (r *AttackerProfileRepository) Get(ctx context.Context, tenantID, id shared.ID) (attackerprofile.Record, error) {
	p, err := ScanAttackerProfile(r.db.QueryRowContext(ctx,
		`SELECT `+attackerProfileColumns+`
		   FROM attacker_profiles
		  WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(),
	))
	return p, attackerProfileErr(err, "get attacker profile")
}

// StoredLevels returns the profile's stored network access and credential
// level.
func (r *AttackerProfileRepository) StoredLevels(ctx context.Context, tenantID, id shared.ID) (map[string]string, error) {
	var network, credential sql.NullString
	err := r.db.QueryRowContext(ctx,
		`SELECT capabilities->>'network_access', capabilities->>'credential_level'
		   FROM attacker_profiles WHERE tenant_id = $1 AND id = $2`,
		tenantID.String(), id.String(),
	).Scan(&network, &credential)
	if err != nil {
		return nil, attackerProfileErr(err, "read attacker profile levels")
	}
	return map[string]string{
		attackerprofile.CapNetworkAccess:   network.String,
		attackerprofile.CapCredentialLevel: credential.String,
	}, nil
}

// Create stores a new profile for the tenant.
func (r *AttackerProfileRepository) Create(ctx context.Context, tenantID shared.ID, createdBy *shared.ID, in attackerprofile.Input) (attackerprofile.Record, error) {
	caps, err := json.Marshal(in.Capabilities)
	if err != nil {
		return attackerprofile.Record{}, fmt.Errorf("%w: invalid capabilities", shared.ErrValidation)
	}
	var by any
	if createdBy != nil {
		by = createdBy.String()
	}
	p, err := ScanAttackerProfile(r.db.QueryRowContext(ctx,
		`INSERT INTO attacker_profiles
		        (tenant_id, name, profile_type, description, capabilities, assumptions, is_default, created_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 RETURNING `+attackerProfileColumns,
		tenantID.String(), in.Name, in.ProfileType, in.Description, caps,
		in.Assumptions, in.IsDefault, by,
	))
	if err != nil {
		return p, fmt.Errorf("create attacker profile: %w", err)
	}
	return p, nil
}

// Update rewrites one of the tenant's profiles.
func (r *AttackerProfileRepository) Update(ctx context.Context, tenantID, id shared.ID, in attackerprofile.Input) (attackerprofile.Record, error) {
	caps, err := json.Marshal(in.Capabilities)
	if err != nil {
		return attackerprofile.Record{}, fmt.Errorf("%w: invalid capabilities", shared.ErrValidation)
	}
	p, err := ScanAttackerProfile(r.db.QueryRowContext(ctx,
		`UPDATE attacker_profiles
		    SET name = $3, profile_type = $4, description = $5, capabilities = $6,
		        assumptions = $7, is_default = $8, updated_at = NOW()
		  WHERE tenant_id = $1 AND id = $2
		 RETURNING `+attackerProfileColumns,
		tenantID.String(), id.String(), in.Name, in.ProfileType, in.Description, caps,
		in.Assumptions, in.IsDefault,
	))
	return p, attackerProfileErr(err, "update attacker profile")
}

// Delete removes one of the tenant's profiles and returns its name.
func (r *AttackerProfileRepository) Delete(ctx context.Context, tenantID, id shared.ID) (string, error) {
	var name string
	err := r.db.QueryRowContext(ctx,
		"DELETE FROM attacker_profiles WHERE tenant_id = $1 AND id = $2 RETURNING name",
		tenantID.String(), id.String(),
	).Scan(&name)
	return name, attackerProfileErr(err, "delete attacker profile")
}

// attackerProfileErr maps a missing row to shared.ErrNotFound and wraps any other
// error with what was being done.
func attackerProfileErr(err error, what string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return shared.ErrNotFound
	default:
		return fmt.Errorf("%s: %w", what, err)
	}
}

// ScanAttackerProfile scans the attackerProfileColumns list. A cycle's
// linked-profile list uses it too, so both return the same shape.
func ScanAttackerProfile(scanner interface{ Scan(dest ...any) error }) (attackerprofile.Record, error) {
	var p attackerprofile.Record
	var desc, assumptions, createdBy sql.NullString
	var capabilities []byte
	if err := sqlnull.ScanAsZero(scanner,
		&p.ID, &p.Name, &p.ProfileType, &desc, &capabilities, &assumptions,
		&p.IsDefault, &createdBy, &p.CreatedAt, &p.UpdatedAt,
	); err != nil {
		return p, err
	}
	p.Description = desc.String
	p.Assumptions = assumptions.String
	p.CreatedBy = createdBy.String
	if capabilities != nil {
		_ = json.Unmarshal(capabilities, &p.Capabilities)
	}
	if p.Capabilities == nil {
		p.Capabilities = map[string]any{}
	}
	return p, nil
}
