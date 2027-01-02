package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/domain/webendpoint"
	"github.com/openctemio/openctem/server/pkg/safetext"
)

// The reads behind one origin's path tree (docs/architecture/web-surface.md,
// "Path tree"): every statement carries the tenant and the origin asset id;
// the service checks the caller's data scope on the origin first.

const webPathReadTimeout = 3 * time.Second

// OriginName returns the name of a live asset of the tenant.
func (r *WebEndpointRepository) OriginName(ctx context.Context, tenantID, assetID shared.ID) (string, error) {
	var name string
	err := r.db.QueryRowContext(ctx, `SELECT name FROM assets WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
		tenantID.String(), assetID.String()).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", shared.ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("origin name: %w", err)
	}
	return name, nil
}

// OriginEndpoints returns at most limit endpoint rows of one origin of the
// tenant (idx_web_endpoints_origin), ordered by path template, and whether
// the origin holds more.
func (r *WebEndpointRepository) OriginEndpoints(ctx context.Context, tenantID, assetID shared.ID, limit int) ([]*webendpoint.Endpoint, bool, error) {
	tx, err := beginRead(ctx, r.db.DB, webPathReadTimeout)
	if err != nil {
		return nil, false, fmt.Errorf("begin path read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, "SELECT "+webEndpointColumns+webEndpointFrom+
		" WHERE e.tenant_id = $1 AND e.origin_asset_id = $2 ORDER BY e.path_template, e.method LIMIT $3",
		tenantID.String(), assetID.String(), limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("origin endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]*webendpoint.Endpoint, 0, 256)
	for rows.Next() {
		e, err := scanWebEndpoint(rows)
		if err != nil {
			return nil, false, fmt.Errorf("scan origin endpoint: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("origin endpoints: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, fmt.Errorf("commit path read: %w", err)
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

// The same-check fold (docs/architecture/deduplication.md, "Same issue
// across tools"): two templates of one same-check family that found the
// same thing at one place are linked (rule dast_same_check) and shown as one
// item. A member of such a group whose primary is open on the asset is left
// out of both the counts and the list; the primary carries the group's
// worst severity and the titles of the other checks. Both reads apply the
// same predicate, so a node's count is the number of items it lists.

// openFinding is the open-finding predicate of the asset for alias a, with
// the member visibility rule when member is set.
func openFinding(a string, member bool) string {
	q := a + `.tenant_id = $1 AND ` + a + `.asset_id = $2 AND NOT ` + a + `.branch_only AND ` +
		vulnerability.OpenStatusSQL(a+".status") + ` AND ` + vulnerability.NotHeldSQL(a+".verification_state")
	if member {
		q += ` AND ` + vulnerability.FindingMemberVisibilitySQL(a, "$1::uuid", "$4::uuid")
	}
	return q
}

// openAndGroups is the WITH clause both reads start from: the asset's open
// findings the reader sees (op), the same-check links between two of them
// (sc: the member is folded into its primary), and per primary the worst
// severity and the titles of its folded members (g). The links are read
// through the open findings' ids (idx_finding_issue_links_primary), never
// the tenant's whole link table.
func openAndGroups(member bool) string {
	return `WITH op AS MATERIALIZED (
		SELECT f.id, f.tenant_id, f.asset_id, f.location_key, f.severity, f.status, f.title, f.message
		FROM findings f WHERE ` + openFinding("f", member) + `),
	sc AS MATERIALIZED (
		SELECT l.primary_id, l.member_id FROM op p
		JOIN finding_issue_links l ON l.tenant_id = p.tenant_id AND l.primary_id = p.id AND l.state = 'active' AND l.rule = 'dast_same_check'
		JOIN op m ON m.id = l.member_id),
	g AS (
		SELECT sc.primary_id, (array_agg(m.severity ORDER BY dash_severity_rank(m.severity), m.id))[1] AS worst,
		       array_agg(COALESCE(NULLIF(m.title, ''), m.message) ORDER BY m.id) AS titles
		FROM sc JOIN op m ON m.id = sc.member_id GROUP BY sc.primary_id) `
}

// groupSeverity is the severity a folded item shows: the worst of the
// primary and its members.
const groupSeverity = `CASE WHEN g.worst IS NOT NULL AND dash_severity_rank(g.worst) < dash_severity_rank(f.severity) THEN g.worst ELSE f.severity END`

// notFolded leaves out the folded members.
const notFolded = ` NOT EXISTS (SELECT 1 FROM sc WHERE sc.member_id = f.id)`

// findingEndpointJoin links a finding to the endpoint of its web location,
// when the endpoint belongs to the same tenant and the same origin asset
// (finding_web_locations, PK tenant_id + finding_id).
const findingEndpointJoin = ` LEFT JOIN finding_web_locations w ON w.tenant_id = f.tenant_id AND w.finding_id = f.id
	LEFT JOIN web_endpoints e ON e.tenant_id = w.tenant_id AND e.id = w.endpoint_id AND e.origin_asset_id = f.asset_id`

// openFindingsByLocationSQL groups the open findings of one asset by
// location key and severity (idx_findings_tenant_asset_status), a
// same-check group counted once at its worst severity.
//
//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
func openFindingsByLocationSQL(member bool) string {
	return openAndGroups(member) + `SELECT COALESCE(f.location_key, ''), ` + groupSeverity + `, COUNT(*), COALESCE(e.path_template, ''), COALESCE(e.method, '')
	FROM op f` + findingEndpointJoin + ` LEFT JOIN g ON g.primary_id = f.id WHERE` + notFolded +
		` GROUP BY 1, 2, 4, 5 LIMIT $3`
}

// openURLFindingsSQL lists the asset's open findings with a URL location or
// a link to an endpoint, a same-check group as one row.
//
//nolint:gosec // G202: fixed SQL fragments and numbered placeholders only
func openURLFindingsSQL(member bool) string {
	return openAndGroups(member) + `SELECT f.id::text, COALESCE(NULLIF(f.title, ''), f.message), ` + groupSeverity + `, f.status, COALESCE(f.location_key, ''),
	COALESCE(e.path_template, ''), COALESCE(e.method, ''), COALESCE(g.titles, '{}') FROM op f` + findingEndpointJoin +
		` LEFT JOIN g ON g.primary_id = f.id WHERE` + notFolded +
		` AND (f.location_key LIKE 'url:%' OR e.id IS NOT NULL) ORDER BY f.id LIMIT $3`
}

var (
	openFindingsByLocation       = openFindingsByLocationSQL(false)
	openFindingsByLocationMember = openFindingsByLocationSQL(true)
	openURLFindings              = openURLFindingsSQL(false)
	openURLFindingsMember        = openURLFindingsSQL(true)
)

// openFindingsByLocationAs and openURLFindingsAs are the two finding reads
// of a path tree as v sees them, with their arguments.
func openFindingsByLocationAs(tenantID, assetID shared.ID, v webendpoint.FindingViewer) (string, []any) {
	args := make([]any, 0, 4)
	args = append(args, tenantID.String(), assetID.String(), webendpoint.MaxPathFindingRows)
	if v.MemberUserID == "" {
		return openFindingsByLocation, args
	}
	return openFindingsByLocationMember, append(args, v.MemberUserID)
}

func openURLFindingsAs(tenantID, assetID shared.ID, v webendpoint.FindingViewer) (string, []any) {
	args := make([]any, 0, 4)
	args = append(args, tenantID.String(), assetID.String(), webendpoint.MaxPathFindingRows)
	if v.MemberUserID == "" {
		return openURLFindings, args
	}
	return openURLFindingsMember, append(args, v.MemberUserID)
}

// OriginOpenFindings groups the origin asset's open findings by location
// key and severity, as v sees them.
func (r *WebEndpointRepository) OriginOpenFindings(ctx context.Context, tenantID, assetID shared.ID, v webendpoint.FindingViewer) ([]webendpoint.PathFinding, error) {
	tx, err := beginRead(ctx, r.db.DB, webPathReadTimeout)
	if err != nil {
		return nil, fmt.Errorf("begin path findings: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	q, args := openFindingsByLocationAs(tenantID, assetID, v)
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("origin findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]webendpoint.PathFinding, 0, 32)
	for rows.Next() {
		var f webendpoint.PathFinding
		if err := rows.Scan(&f.LocationKey, &f.Severity, &f.Count, &f.Template, &f.Method); err != nil {
			return nil, fmt.Errorf("scan origin finding: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("origin findings: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit path findings: %w", err)
	}
	return out, nil
}

// OriginURLFindings returns the origin asset's open findings with a URL
// location (titles bounded by the column), at most MaxPathFindingRows.
func (r *WebEndpointRepository) OriginURLFindings(ctx context.Context, tenantID, assetID shared.ID, v webendpoint.FindingViewer) ([]webendpoint.FindingRow, error) {
	tx, err := beginRead(ctx, r.db.DB, webPathReadTimeout)
	if err != nil {
		return nil, fmt.Errorf("begin node findings: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	q, args := openURLFindingsAs(tenantID, assetID, v)
	rows, err := tx.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("node findings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make([]webendpoint.FindingRow, 0, 16)
	for rows.Next() {
		var f webendpoint.FindingRow
		var also pq.StringArray
		if err := rows.Scan(&f.ID, shown(&f.Title), &f.Severity, &f.Status, &f.LocationKey, &f.Template, &f.Method, &also); err != nil {
			return nil, fmt.Errorf("scan node finding: %w", err)
		}
		for i := range also {
			also[i] = safetext.RedactSecrets(also[i])
		}
		f.AlsoFoundBy = also
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("node findings: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit node findings: %w", err)
	}
	return out, nil
}
