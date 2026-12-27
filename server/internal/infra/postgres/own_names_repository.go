package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// OwnNamesRepository tells which names belong to an organization: names of its
// assets, their parent domains, and its members' e-mail addresses.
type OwnNamesRepository struct{ db *DB }

// NewOwnNamesRepository creates the repository.
func NewOwnNamesRepository(db *DB) *OwnNamesRepository { return &OwnNamesRepository{db: db} }

// OwnNames returns the names (lower case) that are the organization's own.
// known is false while domains of its assets are still being worked out: then
// nothing may be concluded from a name that is not returned.
func (r *OwnNamesRepository) OwnNames(ctx context.Context, tenantID shared.ID, names []string) (own []string, known bool, err error) {
	if len(names) == 0 {
		return nil, true, nil
	}
	var pending bool
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM asset_domain_queue WHERE tenant_id = $1)`,
		tenantID.String()).Scan(&pending); err != nil {
		return nil, false, fmt.Errorf("own names: %w", err)
	}
	if pending {
		return nil, false, nil
	}
	own, err = r.strings(ctx, `SELECT n FROM unnest($2::text[]) AS n
		WHERE EXISTS (SELECT 1 FROM asset_domain_memberships d WHERE d.tenant_id = $1 AND d.key = n)
		   OR EXISTS (SELECT 1 FROM asset_domain_memberships d WHERE d.tenant_id = $1 AND d.key = '*.' || n)
		   OR EXISTS (SELECT 1 FROM assets a WHERE a.tenant_id = $1 AND a.name = n)`, tenantID.String(), pq.Array(names))
	if err != nil {
		return nil, false, err
	}
	emails, err := r.strings(ctx, `SELECT DISTINCT lower(u.email) FROM tenant_members m JOIN users u ON u.id = m.user_id WHERE m.tenant_id = $1`,
		tenantID.String())
	if err != nil {
		return nil, false, err
	}
	people := map[string]bool{}
	for _, e := range emails {
		local, domain, ok := strings.Cut(e, "@")
		if !ok {
			continue
		}
		if strings.Contains(local, ".") {
			people[local] = true
		}
		for strings.Contains(domain, ".") {
			people[domain] = true
			_, domain, _ = strings.Cut(domain, ".")
		}
	}
	for _, n := range names {
		if people[n] {
			own = append(own, n)
		}
	}
	return own, true, nil
}

func (r *OwnNamesRepository) strings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("own names: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("own names: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}
