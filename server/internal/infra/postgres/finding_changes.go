package postgres

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// changesSinceSQL looks through at most $5 changes of the organization, in the
// order they happened, and takes the person's among them. The scan has an end
// of its own, so an organization with many changes costs a bounded read and
// the next call goes on from there. The first condition on created_at is the
// one idx_finding_activities_tenant_created can use.
//
// A comment for the organization only is left out: it must not even be told of.
// Of a pentest finding only what its client sees in the console is told, to
// everybody: the query does not know who is the client. Findings of assets that
// are out of scope are left out, as in the lists.
var changesSinceSQL = `
	WITH scan AS MATERIALIZED (
		SELECT id, finding_id, activity_type, changes->>'comment_id' AS comment_id, created_at FROM finding_activities
		WHERE tenant_id = $1 AND created_at >= $2 AND (created_at, id) > ($2, $3::uuid) AND created_at < $4
		ORDER BY created_at, id LIMIT $5
	), last AS (
		SELECT id, created_at, (SELECT count(*) FROM scan) AS looked FROM scan ORDER BY created_at DESC, id DESC LIMIT 1
	)
	SELECT last.created_at, last.id, last.looked, c.created_at, c.id, c.finding_id, c.activity_type
	FROM last LEFT JOIN LATERAL (
		SELECT s.id, s.finding_id, s.activity_type, s.created_at
		FROM scan s JOIN findings ON findings.id = s.finding_id AND findings.tenant_id = $1
		WHERE s.activity_type = ANY($6) AND NOT findings.asset_out_of_scope AND ` + vulnerability.RelatedToUserSQL("$1", "$7") + `
			AND (s.activity_type <> 'comment_added' OR EXISTS (SELECT 1 FROM finding_comments fc
				WHERE fc.tenant_id = $1 AND fc.finding_id = s.finding_id AND fc.id::text = s.comment_id AND NOT fc.is_internal
				AND (findings.source <> 'pentest' OR fc.visibility = 'client')))
			AND (findings.source <> 'pentest' OR s.activity_type = ANY($9))
		ORDER BY s.created_at, s.id LIMIT $8
	) c ON TRUE
	ORDER BY c.created_at, c.id`

// ChangesSince reads the changes on the findings related to a person. It does
// not decide who may open them: the caller reads each finding as the person.
func (r *FindingActivityRepository) ChangesSince(ctx context.Context, q vulnerability.ChangesQuery) (vulnerability.FindingChanges, error) {
	fail := func(err error) (vulnerability.FindingChanges, error) {
		return vulnerability.FindingChanges{}, fmt.Errorf("changes since: %w", err)
	}
	// One more than asked for says that others follow.
	rows, err := r.db.QueryContext(ctx, changesSinceSQL, q.TenantID.String(), q.After.At, q.After.ID.String(), q.Before, q.Scan,
		pq.Array(typeNames(q.Types)), q.UserID.String(), q.Limit+1, pq.Array(typeNames(vulnerability.ClientVisibleActivityTypes)))
	if err != nil {
		return fail(err)
	}
	defer func() { _ = rows.Close() }()
	out := vulnerability.FindingChanges{End: q.After}
	for rows.Next() {
		var (
			end             vulnerability.ChangePlace
			endID           string
			looked          int
			at              sql.NullTime
			id, finding, as sql.NullString
		)
		if err := rows.Scan(&end.At, &endID, &looked, &at, &id, &finding, &as); err != nil {
			return fail(err)
		}
		if end.ID, err = shared.IDFromString(endID); err != nil {
			return fail(err)
		}
		if len(out.Changes) == 0 {
			out.End, out.More = end, looked == q.Scan
		}
		if !id.Valid {
			continue // looked through, nothing of the person
		}
		if len(out.Changes) == q.Limit {
			out.End, out.More = out.Changes[q.Limit-1].ChangePlace, true
			break
		}
		c := vulnerability.FindingChange{Type: vulnerability.ActivityType(as.String)}
		c.At = at.Time.UTC()
		if c.ID, err = shared.IDFromString(id.String); err != nil {
			return fail(err)
		}
		if c.FindingID, err = shared.IDFromString(finding.String); err != nil {
			return fail(err)
		}
		out.Changes = append(out.Changes, c)
	}
	if err := rows.Err(); err != nil {
		return fail(err)
	}
	out.End.At = out.End.At.UTC()
	return out, nil
}

func typeNames(types []vulnerability.ActivityType) []string {
	out := make([]string, 0, len(types))
	for _, t := range types {
		out = append(out, string(t))
	}
	return out
}
