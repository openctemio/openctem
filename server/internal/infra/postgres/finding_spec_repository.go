package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/filterspec"
	"github.com/openctemio/openctem/server/pkg/pagination"
)

// Findings read by a compiled RFC-048 filter (docs/rfcs/RFC-048-list-query-contract.md).
// The WHERE clause comes only from filterspec.Compile against
// vulnerability.FindingFields, so it always starts with the tenant predicate
// and carries the caller's data scope.

// findingListTimeout bounds one list, count, stats or SLA statement
// (RFC-048 §3.7): a search or filter that cannot finish in time is a 503
// QUERY_TIMEOUT, never a request that holds a connection for minutes.
const findingListTimeout = interactiveReadTimeout

// maxFindingPageRows is the largest findings page (pagination.New clamps to it).
const maxFindingPageRows = 100

var errUncompiledFindingFilter = errors.New("finding filter was not compiled for the findings registry")

// findingRowQuerier is a connection or a transaction.
type findingRowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// beginFindingRead opens a read-only transaction whose statements stop after
// findingListTimeout. The caller rolls it back (or commits).
func (r *FindingRepository) beginFindingRead(ctx context.Context) (*sql.Tx, error) {
	tx, err := beginRead(ctx, r.db.DB, findingListTimeout)
	if err != nil {
		return nil, fmt.Errorf("begin finding read: %w", err)
	}
	return tx, nil
}

// findingTimeout maps a statement timeout (query_canceled) to
// vulnerability.ErrFindingQueryTimeout, so the handler answers a typed 503
// instead of a 500 (counted and logged by readTimeout).
func findingTimeout(ctx context.Context, err error) error {
	return readTimeout(ctx, readFindings, vulnerability.ErrFindingQueryTimeout, err)
}

// checkFindingWhere is defense in depth: a WHERE that does not start with the
// findings tenant predicate did not come from Compile and is refused.
func checkFindingWhere(w *filterspec.Where) error {
	if w == nil || !strings.HasPrefix(w.SQL, vulnerability.FindingFields.TenantSQL+" = $") || w.OrderBy == "" {
		return errUncompiledFindingFilter
	}
	return nil
}

// findingCountSQL counts the findings a compiled WHERE selects: all of them,
// or with capped at most vulnerability.FindingCountCap+1, so the count never
// reads the rest of a large organization.
func findingCountSQL(where string, capped bool) string {
	if !capped {
		return "SELECT COUNT(*) FROM findings WHERE " + where
	}
	//nolint:gosec // G202: where comes only from filterspec.Compile (registry SQL, bound values)
	return fmt.Sprintf("SELECT COUNT(*) FROM (SELECT 1 FROM findings WHERE %s LIMIT %d) c", where, vulnerability.FindingCountCap+1)
}

// findingWindowRows is how many findings of the list findingWindowWhere reads.
const findingWindowRows = 2000

// findingWindowWhere narrows w to the first findingWindowRows findings of the
// organization's list, for a member with a data scope and a long list (more).
// w alone makes PostgreSQL read and sort every finding the member sees; the
// first rows of the list come from its index. w still applies whole, so the
// window never shows a finding w would not. A full page out of it is the page
// of w: every finding outside the window sorts behind it. A page that is not
// full proves nothing, and the caller runs w alone.
//
// "" means w alone: a short list is read quickly as it is, a page behind the
// window cannot come from it, and an order that does not start as the list's
// own order does may have no index to give its first findings.
func findingWindowWhere(w *filterspec.Where, page pagination.Pagination, more bool) string {
	if !more || w.Unscoped == "" || !w.LeadsDefault || page.Offset()+page.Limit() > findingWindowRows {
		return ""
	}
	//nolint:gosec // G202: both conditions come only from filterspec.Compile (registry SQL, bound values)
	return fmt.Sprintf("%s AND findings.id = ANY(ARRAY(SELECT findings.id FROM findings WHERE %s ORDER BY %s LIMIT %d))",
		w.SQL, w.Unscoped, w.OrderBy, findingWindowRows)
}

// ListWhere lists one page of findings matching a compiled filter, with the
// total, in one read-only transaction with a statement timeout.
func (r *FindingRepository) ListWhere(ctx context.Context, w *filterspec.Where, page pagination.Pagination) (pagination.Result[*vulnerability.Finding], error) {
	res, _, err := r.listWhere(ctx, w, page, false, false, nil)
	return res, err
}

// ListWhereCapped is ListWhere with a total that stops at
// vulnerability.FindingCountCap; more says that further findings match.
func (r *FindingRepository) ListWhereCapped(ctx context.Context, w *filterspec.Where, page pagination.Pagination) (res pagination.Result[*vulnerability.Finding], more bool, err error) {
	return r.listWhere(ctx, w, page, true, false, nil)
}

// ListWhereNoted is ListWhere (with capped, ListWhereCapped), and notes how
// many of the findings w selects are held for a check, counted by the
// statement that counts the list.
//
// With marked it also says whether any finding is marked as a duplicate of one
// on the page. It looks at every finding of the organization, so also at those
// the caller cannot read: it only decides whether their count is worth asking
// for (FindingPageFactsWhere) and never leaves the server. As the time of that
// read depends on it, it is for callers with all data only.
func (r *FindingRepository) ListWhereNoted(ctx context.Context, w *filterspec.Where, page pagination.Pagination, capped, marked bool) (pagination.Result[*vulnerability.Finding], bool, vulnerability.FindingListNotes, error) {
	var notes vulnerability.FindingListNotes
	result, more, err := r.listWhere(ctx, w, page, capped, marked, &notes)
	return result, more, notes, err
}

// withMarked puts the look for a marked duplicate before the columns of
// selectList.
func withMarked(selectList string) (string, error) {
	columns, ok := strings.CutPrefix(strings.TrimSpace(selectList), "SELECT ")
	if !ok {
		return "", errors.New("the columns of the findings list do not start with SELECT: no place for the marked duplicates")
	}
	return "SELECT EXISTS(SELECT 1 FROM findings d WHERE d.duplicate_of = findings.id AND d.tenant_id = findings.tenant_id), " + columns, nil
}

// listWhere fills notes, when there are any, as ListWhereNoted says.
func (r *FindingRepository) listWhere(ctx context.Context, w *filterspec.Where, page pagination.Pagination, capped, marked bool, notes *vulnerability.FindingListNotes) (pagination.Result[*vulnerability.Finding], bool, error) {
	var empty pagination.Result[*vulnerability.Finding]
	if err := checkFindingWhere(w); err != nil {
		return empty, false, err
	}
	selectList, scan := r.selectQuery(), r.scanFindingFromRows
	if marked && notes != nil {
		var err error
		if selectList, err = withMarked(selectList); err != nil {
			return empty, false, err
		}
		scan = func(rows *sql.Rows) (*vulnerability.Finding, error) {
			var rowMarked bool
			f, err := r.doScan(func(dest ...any) error { return scanNullAsZero(rows, append([]any{&rowMarked}, dest...)...) })
			notes.Marked = notes.Marked || rowMarked
			return f, err
		}
	}
	tx, err := r.beginFindingRead(ctx)
	if err != nil {
		return empty, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var total int64
	countSQL := findingCountSQL(w.SQL, capped)
	if notes == nil {
		err = tx.QueryRowContext(ctx, countSQL, w.Args...).Scan(&total)
	} else {
		countSQL = "SELECT (" + countSQL + "), (" + findingHeldCountSQL(w.SQL) + ")"
		err = tx.QueryRowContext(ctx, countSQL, w.Args...).Scan(&total, &notes.Held)
	}
	if err != nil {
		return empty, false, findingTimeout(ctx, fmt.Errorf("failed to count findings: %w", err))
	}
	more := capped && total > vulnerability.FindingCountCap
	if more {
		total = vulnerability.FindingCountCap
	}
	var findings []*vulnerability.Finding
	if first := findingWindowWhere(w, page, more); first != "" {
		// A short window page is read again in full. Its rows are the start of
		// the full page, so what scan noted about them stays true.
		if findings, err = findingPage(ctx, tx, selectList, scan, first, w, page); err != nil {
			return empty, false, err
		}
	}
	if len(findings) < page.Limit() {
		if findings, err = findingPage(ctx, tx, selectList, scan, w.SQL, w, page); err != nil {
			return empty, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return empty, false, fmt.Errorf("commit finding list: %w", err)
	}
	return pagination.NewResult(findings, total, page), more, nil
}

// findingPage reads one page of where, a condition with the arguments and the
// order of w. selectList and scan are the columns and how a row of them is read.
func findingPage(ctx context.Context, tx *sql.Tx, selectList string, scan func(*sql.Rows) (*vulnerability.Finding, error), where string, w *filterspec.Where, page pagination.Pagination) ([]*vulnerability.Finding, error) {
	query := buildFindingPageQuery(selectList, where, w.OrderBy, page.Limit(), page.Offset())
	rows, err := tx.QueryContext(ctx, query, w.Args...)
	if err != nil {
		return nil, findingTimeout(ctx, fmt.Errorf("failed to query findings: %w", err))
	}
	defer func() { _ = rows.Close() }()
	// A constant capacity: pagination.New caps a page at maxFindingPageRows,
	// and the allocation must not depend on a request value.
	findings := make([]*vulnerability.Finding, 0, maxFindingPageRows)
	for rows.Next() {
		f, err := scan(rows)
		if err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, findingTimeout(ctx, fmt.Errorf("failed to iterate findings: %w", err))
	}
	return findings, nil
}

// CountWhere counts the findings matching a compiled filter.
func (r *FindingRepository) CountWhere(ctx context.Context, w *filterspec.Where) (int64, error) {
	if err := checkFindingWhere(w); err != nil {
		return 0, err
	}
	tx, err := r.beginFindingRead(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var total int64
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM findings WHERE "+w.SQL, w.Args...).Scan(&total); err != nil {
		return 0, findingTimeout(ctx, fmt.Errorf("failed to count findings: %w", err))
	}
	return total, tx.Commit()
}

// GetStatsWhere computes the findings stats over a compiled filter, so the
// numbers count exactly the rows ListWhere lists for the same filter.
func (r *FindingRepository) GetStatsWhere(ctx context.Context, w *filterspec.Where) (*vulnerability.FindingStats, error) {
	if err := checkFindingWhere(w); err != nil {
		return nil, err
	}
	tx, err := r.beginFindingRead(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	stats, err := r.queryFindingStats(ctx, tx, findingStatsSelect+" WHERE "+w.SQL, w.Args)
	if err != nil {
		return nil, findingTimeout(ctx, err)
	}
	return stats, tx.Commit()
}

// slaBreakdownSelect counts a filtered population by SLA standing. The age
// buckets partition the past-due findings: the first also takes a missing
// deadline so the buckets always add up to past_due.
const slaBreakdownSelect = `
	SELECT
		COUNT(*),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue')),
		COUNT(*) FILTER (WHERE sla_status = 'warning'),
		COUNT(*) FILTER (WHERE sla_status = 'on_track'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND (sla_deadline IS NULL OR sla_deadline > NOW() - INTERVAL '7 days')),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND sla_deadline <= NOW() - INTERVAL '7 days' AND sla_deadline > NOW() - INTERVAL '30 days'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND sla_deadline <= NOW() - INTERVAL '30 days' AND sla_deadline > NOW() - INTERVAL '90 days'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND sla_deadline <= NOW() - INTERVAL '90 days'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND severity = 'critical'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND severity = 'high'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND severity = 'medium'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND severity = 'low'),
		COUNT(*) FILTER (WHERE sla_status IN ('exceeded','overdue') AND severity IN ` + vulnerability.InformationalSeveritiesSQL + `)
	FROM findings
`

// GetSLABreakdownWhere counts the findings a compiled filter selects by SLA
// standing. It runs over the same WHERE (tenant, data scope, filters) as
// ListWhere, so its numbers agree with the list.
func (r *FindingRepository) GetSLABreakdownWhere(ctx context.Context, w *filterspec.Where) (*vulnerability.SLABreakdown, error) {
	if err := checkFindingWhere(w); err != nil {
		return nil, err
	}
	b := &vulnerability.SLABreakdown{PastDueBySeverity: map[vulnerability.Severity]int64{}}
	var crit, high, med, low, info int64
	tx, err := r.beginFindingRead(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := tx.QueryRowContext(ctx, slaBreakdownSelect+" WHERE "+w.SQL, w.Args...).Scan(
		&b.Total, &b.PastDue, &b.DueSoon, &b.OnTrack,
		&b.UpTo7, &b.D8to30, &b.D31to90, &b.Over90,
		&crit, &high, &med, &low, &info,
	); err != nil {
		return nil, findingTimeout(ctx, fmt.Errorf("failed to get sla breakdown: %w", err))
	}
	b.PastDueBySeverity[vulnerability.SeverityCritical] = crit
	b.PastDueBySeverity[vulnerability.SeverityHigh] = high
	b.PastDueBySeverity[vulnerability.SeverityMedium] = med
	b.PastDueBySeverity[vulnerability.SeverityLow] = low
	b.PastDueBySeverity[vulnerability.SeverityInfo] = info
	return b, tx.Commit()
}

// findingExportTimeout bounds one export statement (RFC-048 §3.7).
const findingExportTimeout = 60 * time.Second

// MaxFindingExportBatch is the number of rows one export statement reads.
const MaxFindingExportBatch = 1000

// ExportSortedWhere streams up to limit findings matching a compiled filter,
// in the filter's own order (w.OrderBy, which always ends with the id
// tie-breaker), to emit in batches. All batches read one snapshot (a
// read-only REPEATABLE READ transaction), so a row is never exported twice or
// skipped while findings change, and each statement has a timeout. more says
// whether rows past limit exist. An emit error stops the export.
//
// slotKey (tenant and user) admits one export per key across every API
// replica: a transaction advisory lock, released when the export's
// transaction ends, however it ends. A held slot is
// vulnerability.ErrExportInProgress.
func (r *FindingRepository) ExportSortedWhere(ctx context.Context, w *filterspec.Where, slotKey string, limit int,
	emit func([]*vulnerability.Finding) error,
) (rows int, more bool, err error) {
	if err := checkFindingWhere(w); err != nil {
		return 0, false, err
	}
	if limit <= 0 {
		return 0, false, nil
	}
	tx, err := beginReadSnapshot(ctx, r.db.DB, findingExportTimeout)
	if err != nil {
		return 0, false, fmt.Errorf("begin finding export: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var got bool
	if err := tx.QueryRowContext(ctx, `SELECT pg_try_advisory_xact_lock(hashtext('findings_export'), hashtext($1))`, slotKey).Scan(&got); err != nil {
		return 0, false, fmt.Errorf("take finding export slot: %w", err)
	}
	if !got {
		return 0, false, vulnerability.ErrExportInProgress
	}
	for rows <= limit {
		// One row past the limit tells whether the export is truncated.
		n := min(MaxFindingExportBatch, limit+1-rows)
		query := buildFindingPageQuery(r.selectQuery(), w.SQL, w.OrderBy, n, rows)
		batch, err := r.queryFindingBatch(ctx, tx, query, w.Args, n)
		if err != nil {
			return rows, false, err
		}
		if rows+len(batch) > limit {
			more = true
			batch = batch[:limit-rows]
		}
		if len(batch) > 0 {
			if err := emit(batch); err != nil {
				return rows, more, err
			}
			rows += len(batch)
		}
		if more || len(batch) < n {
			break
		}
	}
	return rows, more, tx.Commit()
}

func (r *FindingRepository) queryFindingBatch(ctx context.Context, tx *sql.Tx, query string, args []any, n int) ([]*vulnerability.Finding, error) {
	res, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to export findings: %w", err)
	}
	defer res.Close()
	out := make([]*vulnerability.Finding, 0, min(n, MaxFindingExportBatch))
	for res.Next() {
		f, err := r.scanFindingFromRows(res)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	if err := res.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate exported findings: %w", err)
	}
	return out, nil
}

// maxFindingFacets bounds the COUNT FILTER columns of one CountFacetsWhere.
// The quick views use the most, one statement per related_to value: the one
// with no related_to has 18 when every view is named
// (TestQuickViewsFitOneFacetCount). Every column is a filter over the
// same single scan, so a column costs little next to the scan itself.
const maxFindingFacets = 24

// CountFacetsWhere counts, in one statement, the findings matching each
// facet predicate among the rows a compiled filter selects (the quick-view
// counts). w comes from filterspec.CompileFacets: its WHERE is the scoped
// one, and every predicate only narrows it inside COUNT(*) FILTER, so no
// count can reach outside the caller's tenant or data scope. It runs in a
// read-only transaction with the list's statement timeout; a timeout is
// vulnerability.ErrFindingCountTimeout.
func (r *FindingRepository) CountFacetsWhere(ctx context.Context, w *filterspec.Where, preds []string) ([]int64, error) {
	return r.countFacets(ctx, w, preds, false)
}

// CountFacetsWhereCapped is CountFacetsWhere with each count stopped at
// vulnerability.FindingCountCap+1 (cappedFacetsSQL): a result above the cap
// says more match than the cap, and the caller shows the cap.
func (r *FindingRepository) CountFacetsWhereCapped(ctx context.Context, w *filterspec.Where, preds []string) ([]int64, error) {
	return r.countFacets(ctx, w, preds, true)
}

// cappedFacetsSQL counts each predicate over the findings where selects, at
// most vulnerability.FindingCountCap+1 each. One read of the first matches
// answers all of them when no more than the cap match, so a filter that no
// index serves is read once and not once per facet. Only when more match is a
// facet still under the cap counted by itself: a common one stops early and a
// rare one can use its index. PostgreSQL runs a subquery of a CASE only when
// its branch is taken.
func cappedFacetsSQL(where string, preds []string) string {
	limit := strconv.Itoa(vulnerability.FindingCountCap)
	flags, sums, cols := make([]string, len(preds)), make([]string, len(preds)), make([]string, len(preds))
	for i, p := range preds {
		n := strconv.Itoa(i)
		flags[i] = "(" + p + ") AS f" + n
		sums[i] = "COUNT(*) FILTER (WHERE m.f" + n + ") AS c" + n
		cols[i] = "CASE WHEN s.n <= " + limit + " OR s.c" + n + " > " + limit + " THEN s.c" + n +
			" ELSE (" + findingCountSQL(where+" AND ("+p+")", true) + ") END"
	}
	return "SELECT " + strings.Join(cols, ", ") + " FROM (SELECT COUNT(*) AS n, " + strings.Join(sums, ", ") +
		" FROM (SELECT " + strings.Join(flags, ", ") + " FROM findings WHERE " + where + " LIMIT " + strconv.Itoa(vulnerability.FindingCountCap+1) + ") m) s"
}

func (r *FindingRepository) countFacets(ctx context.Context, w *filterspec.Where, preds []string, capped bool) ([]int64, error) {
	if err := checkFindingWhere(w); err != nil {
		return nil, err
	}
	if len(preds) == 0 || len(preds) > maxFindingFacets {
		return nil, fmt.Errorf("count findings: %d facets (want 1..%d)", len(preds), maxFindingFacets)
	}
	// The predicates and w.SQL come only from filterspec.CompileFacets
	// (registry SQL, bound values).
	query := cappedFacetsSQL(w.SQL, preds)
	if !capped {
		cols := make([]string, len(preds))
		for i, p := range preds {
			cols[i] = "COUNT(*) FILTER (WHERE " + p + ")"
		}
		query = "SELECT " + strings.Join(cols, ", ") + " FROM findings WHERE " + w.SQL //nolint:gosec // G202: see above
	}
	tx, err := beginRead(ctx, r.db.DB, findingListTimeout)
	if err != nil {
		return nil, fmt.Errorf("begin finding facet count: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	out := make([]int64, len(preds))
	dest := make([]any, len(preds))
	for i := range out {
		dest[i] = &out[i]
	}
	if err := scanNullAsZero(tx.QueryRowContext(ctx, query, w.Args...), dest...); err != nil {
		var pqErr *pq.Error
		if (errors.As(err, &pqErr) && pqErr.Code == "57014") || errors.Is(err, context.DeadlineExceeded) {
			return nil, vulnerability.ErrFindingCountTimeout
		}
		return nil, fmt.Errorf("failed to count finding facets: %w", err)
	}
	return out, tx.Commit()
}

// RelatedFindingsExceed reports whether more than n findings are related to
// the user as relation says (vulnerability.RelatedFindingIDsSQL; a finding
// related twice counts twice). It reads at most n+1 of them, with the list's
// statement timeout. An unknown relation has none.
func (r *FindingRepository) RelatedFindingsExceed(ctx context.Context, relation, tenantID, userID string, n int) (bool, error) {
	ids := vulnerability.RelatedFindingIDsSQL(relation, "$1", "$2")
	if ids == "" {
		return false, nil
	}
	tx, err := beginRead(ctx, r.db.DB, findingListTimeout)
	if err != nil {
		return false, fmt.Errorf("begin related findings probe: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var got int
	// ids is registry SQL; the values are bound.
	query := "SELECT COUNT(*) FROM (SELECT 1 FROM (" + ids + ") related LIMIT $3) first" //nolint:gosec // G202: see above
	if err := tx.QueryRowContext(ctx, query, tenantID, userID, n+1).Scan(&got); err != nil {
		var pqErr *pq.Error
		if (errors.As(err, &pqErr) && pqErr.Code == "57014") || errors.Is(err, context.DeadlineExceeded) {
			return false, vulnerability.ErrFindingCountTimeout
		}
		return false, fmt.Errorf("failed to probe related findings: %w", err)
	}
	return got > n, tx.Commit()
}

// IDsWhere returns up to limit ids of the findings matching a compiled
// filter, in id order, in one read-only statement with the list timeout.
// Bulk changes by filter select their rows with it.
func (r *FindingRepository) IDsWhere(ctx context.Context, w *filterspec.Where, limit int) ([]shared.ID, error) {
	if err := checkFindingWhere(w); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, nil
	}
	tx, err := beginRead(ctx, r.db.DB, findingListTimeout)
	if err != nil {
		return nil, fmt.Errorf("begin finding ids: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// w.SQL comes only from filterspec.Compile (registry SQL, bound values).
	query := "SELECT findings.id FROM findings WHERE " + w.SQL + //nolint:gosec // G202: see above
		fmt.Sprintf(" ORDER BY findings.id LIMIT $%d", w.NextArg)
	rows, err := tx.QueryContext(ctx, query, append(append([]any(nil), w.Args...), limit)...)
	if err != nil {
		return nil, fmt.Errorf("failed to select finding ids: %w", err)
	}
	defer rows.Close()
	out := make([]shared.ID, 0, min(limit, 1024))
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		id, err := shared.IDFromString(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate finding ids: %w", err)
	}
	return out, tx.Commit()
}
