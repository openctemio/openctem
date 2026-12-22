package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// maxContributors bounds one record's contributors list.
const maxContributors = 50

// ViaLabelRepository reads stored agent labels
// (docs/architecture/via-label.md).
type ViaLabelRepository struct {
	db *DB
}

// NewViaLabelRepository creates the reader.
func NewViaLabelRepository(db *DB) *ViaLabelRepository {
	return &ViaLabelRepository{db: db}
}

var _ vialabel.Reader = (*ViaLabelRepository)(nil)

// labelColumns are the columns a labelScan holds, in its order, from via_labels l and the
// person u. A connected agent always acted for a person, so one without a
// person belonged to an account that was deleted.
const labelColumns = `l.id, l.kind, l.name, l.publisher, l.verified, l.suggested, l.person_id,
	COALESCE(NULLIF(u.name, ''), u.email, ''), l.kind = 'connected' AND l.person_id IS NULL`

type labelScan struct {
	id     string
	person sql.NullString
	name   string
	v      vialabel.View
}

func (s *labelScan) view() (vialabel.View, error) {
	id, err := shared.IDFromString(s.id)
	if err != nil {
		return vialabel.View{}, fmt.Errorf("read agent label: %w", err)
	}
	s.v.ID = id
	if s.person.Valid {
		pid, err := shared.IDFromString(s.person.String)
		if err != nil {
			return vialabel.View{}, fmt.Errorf("read agent label: %w", err)
		}
		s.v.Person = &vialabel.Person{ID: pid, Name: s.name}
	}
	return s.v, nil
}

// LabelsOf implements vialabel.Reader.
func (r *ViaLabelRepository) LabelsOf(ctx context.Context, tenantID shared.ID, record vialabel.Record, ids []shared.ID) (map[shared.ID]vialabel.View, error) {
	if !record.Known() {
		return nil, fmt.Errorf("%w: %q has no agent label", shared.ErrValidation, record)
	}
	out := map[shared.ID]vialabel.View{}
	if len(ids) == 0 {
		return out, nil
	}
	raw := make([]string, len(ids))
	for i, id := range ids {
		raw[i] = id.String()
	}
	// The table name is one of the constants checked above.
	rows, err := r.db.QueryContext(ctx, `
		SELECT x.id, `+labelColumns+`
		  FROM `+pq.QuoteIdentifier(string(record))+` x
		  JOIN via_labels l ON l.id = x.via_id AND l.tenant_id = x.tenant_id
		  LEFT JOIN users u ON u.id = l.person_id
		 WHERE x.tenant_id = $1 AND x.id = ANY($2::uuid[]) AND x.via_id IS NOT NULL`,
		tenantID.String(), pq.Array(raw))
	if err != nil {
		return nil, fmt.Errorf("read agent labels: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		var s labelScan
		if err := rows.Scan(&row, &s.id, &s.v.Kind, &s.v.Name, &s.v.Publisher, &s.v.Verified, &s.v.Suggested, &s.person, &s.name, &s.v.FormerMember); err != nil {
			return nil, fmt.Errorf("scan agent label: %w", err)
		}
		rid, err := shared.IDFromString(row)
		if err != nil {
			return nil, fmt.Errorf("read agent label: %w", err)
		}
		if out[rid], err = s.view(); err != nil {
			return nil, err
		}
	}
	return out, rows.Err()
}

// ContributorsOfFinding implements vialabel.Reader.
func (r *ViaLabelRepository) ContributorsOfFinding(ctx context.Context, tenantID, findingID shared.ID) ([]vialabel.Contributor, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT c.first_at, c.last_at, c.actions, `+labelColumns+`
		  FROM (SELECT via_id, min(created_at) AS first_at, max(created_at) AS last_at, count(*) AS actions
		          FROM finding_activities
		         WHERE tenant_id = $1 AND finding_id = $2 AND via_id IS NOT NULL
		         GROUP BY via_id) c
		  JOIN via_labels l ON l.id = c.via_id AND l.tenant_id = $1 AND l.kind <> 'api_key'
		  LEFT JOIN users u ON u.id = l.person_id
		 ORDER BY c.last_at DESC, l.id
		 LIMIT $3`, tenantID.String(), findingID.String(), maxContributors)
	if err != nil {
		return nil, fmt.Errorf("read agent contributors: %w", err)
	}
	defer rows.Close()
	out := []vialabel.Contributor{}
	for rows.Next() {
		var c vialabel.Contributor
		var s labelScan
		if err := rows.Scan(&c.FirstAt, &c.LastAt, &c.Actions, &s.id, &s.v.Kind, &s.v.Name, &s.v.Publisher, &s.v.Verified, &s.v.Suggested, &s.person, &s.name, &s.v.FormerMember); err != nil {
			return nil, fmt.Errorf("scan agent contributor: %w", err)
		}
		if c.View, err = s.view(); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
