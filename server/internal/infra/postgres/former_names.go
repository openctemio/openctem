package postgres

// Names of people as they were when something was written
// (docs/specs/via-person-and-names.md, R7 and R8). user_former_names is
// filled by a trigger on a rename and emptied by one on an erasure.

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

type namesQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

type formerName struct {
	name  string
	until time.Time
}

// formerNames are the former names of some people, the oldest first.
type formerNames map[shared.ID][]formerName

// readFormerNames reads the former names of a page's people with one query.
// The caller has checked that the reader may see the records; people without
// a former name are not in the result.
func readFormerNames(ctx context.Context, q namesQuerier, people []shared.ID) (formerNames, error) {
	ids := make([]string, 0, len(people))
	for _, p := range people {
		if id := p.String(); !p.IsZero() && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	out := formerNames{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT user_id, name, valid_until FROM user_former_names
		WHERE user_id = ANY($1::uuid[]) ORDER BY user_id, valid_until`, pq.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("read former names: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var n formerName
		if err := rows.Scan(&id, &n.name, &n.until); err != nil {
			return nil, fmt.Errorf("scan former name: %w", err)
		}
		uid, err := shared.IDFromString(id)
		if err != nil {
			return nil, fmt.Errorf("read former name: %w", err)
		}
		out[uid] = append(out[uid], n)
	}
	return out, rows.Err()
}

// at is the name the person had at a moment: the first former name that was
// replaced later, else today's.
func (f formerNames) at(person shared.ID, moment time.Time, today string) string {
	for _, n := range f[person] {
		if n.until.After(moment) {
			return n.name
		}
	}
	return today
}
