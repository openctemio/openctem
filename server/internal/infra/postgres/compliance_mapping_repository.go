package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/compliance"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// ComplianceMappingRepository handles finding-to-control mapping persistence.
type ComplianceMappingRepository struct {
	db *DB
}

// NewComplianceMappingRepository creates a new ComplianceMappingRepository.
func NewComplianceMappingRepository(db *DB) *ComplianceMappingRepository {
	return &ComplianceMappingRepository{db: db}
}

const mappingColumns = `id, tenant_id, finding_id, control_id, impact, notes, created_at, created_by`

// Create persists a new mapping.
func (r *ComplianceMappingRepository) Create(ctx context.Context, m *compliance.FindingControlMapping) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO compliance_finding_mappings (`+mappingColumns+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		m.ID().String(), m.TenantID().String(), m.FindingID().String(), m.ControlID().String(),
		string(m.Impact()), m.Notes(), m.CreatedAt(), nullIDPtr(m.CreatedBy()),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return compliance.ErrMappingAlreadyExists
		}
		return fmt.Errorf("failed to create mapping: %w", err)
	}
	return nil
}

// Delete removes a mapping by ID with tenant isolation and returns the row it
// removed.
func (r *ComplianceMappingRepository) Delete(ctx context.Context, tenantID, id shared.ID) (*compliance.FindingControlMapping, error) {
	row := r.db.QueryRowContext(ctx,
		`DELETE FROM compliance_finding_mappings WHERE tenant_id = $1 AND id = $2 RETURNING `+mappingColumns,
		tenantID.String(), id.String(),
	)
	return r.scanMapping(row.Scan)
}

// CountOpenFindingsByControl counts the open findings mapped to each control,
// under the visibility rule of the findings list.
func (r *ComplianceMappingRepository) CountOpenFindingsByControl(ctx context.Context, tenantID shared.ID, controlIDs []shared.ID, scope *shared.DataScope) (map[shared.ID]int, error) {
	ids := make([]string, len(controlIDs))
	for i, id := range controlIDs {
		ids[i] = id.String()
	}
	open := vulnerability.ActiveFindingStatuses()
	statuses := make([]string, len(open))
	for i, st := range open {
		statuses[i] = st.String()
	}
	visible, args := findingVisibleCond(ctx, "f", "$1", scope, []any{tenantID.String(), pq.Array(ids), pq.Array(statuses)})
	rows, err := r.db.QueryContext(ctx,
		`SELECT m.control_id, COUNT(*)
		   FROM compliance_finding_mappings m
		   JOIN findings f ON f.id = m.finding_id AND f.tenant_id = m.tenant_id
		  WHERE m.tenant_id = $1 AND m.control_id = ANY($2::uuid[]) AND f.status = ANY($3)
		    AND NOT f.asset_out_of_scope AND `+visible+`
		  GROUP BY m.control_id`,
		args...,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to count mapped findings: %w", err)
	}
	defer rows.Close()

	counts := make(map[shared.ID]int, len(controlIDs))
	for rows.Next() {
		var idStr string
		var n int
		if err := rows.Scan(&idStr, &n); err != nil {
			return nil, err
		}
		id, err := shared.IDFromString(idStr)
		if err != nil {
			return nil, err
		}
		counts[id] = n
	}
	return counts, rows.Err()
}

// ListByFinding lists all control mappings for a finding.
func (r *ComplianceMappingRepository) ListByFinding(ctx context.Context, tenantID, findingID shared.ID) ([]*compliance.FindingControlMapping, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+mappingColumns+` FROM compliance_finding_mappings WHERE tenant_id = $1 AND finding_id = $2 ORDER BY created_at ASC LIMIT 1000`,
		tenantID.String(), findingID.String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list mappings by finding: %w", err)
	}
	defer rows.Close()

	mappings := make([]*compliance.FindingControlMapping, 0)
	for rows.Next() {
		m, err := r.scanMapping(rows.Scan)
		if err != nil {
			return nil, err
		}
		mappings = append(mappings, m)
	}
	return mappings, rows.Err()
}

// ListByControl lists all finding mappings for a control.
func (r *ComplianceMappingRepository) ListByControl(ctx context.Context, tenantID, controlID shared.ID) ([]*compliance.FindingControlMapping, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT `+mappingColumns+` FROM compliance_finding_mappings WHERE tenant_id = $1 AND control_id = $2 ORDER BY created_at ASC LIMIT 1000`,
		tenantID.String(), controlID.String(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list mappings by control: %w", err)
	}
	defer rows.Close()

	mappings := make([]*compliance.FindingControlMapping, 0)
	for rows.Next() {
		m, err := r.scanMapping(rows.Scan)
		if err != nil {
			return nil, err
		}
		mappings = append(mappings, m)
	}
	return mappings, rows.Err()
}

func (r *ComplianceMappingRepository) scanMapping(scan func(dest ...any) error) (*compliance.FindingControlMapping, error) {
	var (
		idStr, tenantIDStr, findingIDStr, controlIDStr string
		impact                                         string
		notes                                          sql.NullString
		createdAt                                      time.Time
		createdByStr                                   sql.NullString
	)

	err := scanNullAsZero(scanFunc(scan), &idStr, &tenantIDStr, &findingIDStr, &controlIDStr, &impact, &notes, &createdAt, &createdByStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, compliance.ErrMappingNotFound
		}
		return nil, err
	}

	id, _ := shared.IDFromString(idStr)
	tenantID, _ := shared.IDFromString(tenantIDStr)
	findingID, _ := shared.IDFromString(findingIDStr)
	controlID, _ := shared.IDFromString(controlIDStr)

	var createdBy *shared.ID
	if createdByStr.Valid {
		cb, _ := shared.IDFromString(createdByStr.String)
		createdBy = &cb
	}

	return compliance.ReconstituteFindingControlMapping(
		id, tenantID, findingID, controlID,
		compliance.ImpactType(impact), notes.String, createdAt, createdBy,
	), nil
}

// isUniqueViolation is defined in helpers.go
