package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/lib/pq"
)

// TableCoverage is the report line of one table for the synthetic tenants.
type TableCoverage struct {
	Table      string   `json:"table"`
	Scope      string   `json:"scope"`
	Rows       int64    `json:"rows"`
	Columns    int      `json:"columns"`
	Filled     int      `json:"columns_filled"` // columns with at least one non-NULL value
	EmptyCols  []string `json:"empty_columns,omitempty"`
	FillSource string   `json:"source,omitempty"` // api, filler, api+filler
}

// SlowQuery is one pg_stat_statements entry.
type SlowQuery struct {
	MeanMs float64 `json:"mean_ms"`
	MaxMs  float64 `json:"max_ms"`
	Calls  int64   `json:"calls"`
	Query  string  `json:"query"`
}

// Report is the coverage report.
type Report struct {
	Tenants     []string         `json:"tenants"`
	DBSize      string           `json:"db_size"`
	Tables      []*TableCoverage `json:"tables"`
	Filler      []*TableResult   `json:"filler,omitempty"`
	SlowQueries []SlowQuery      `json:"slow_queries,omitempty"`
	TopTables   []string         `json:"largest_tables,omitempty"`
	Catalog     []*TableCoverage `json:"catalog,omitempty"`
}

// BuildReport counts the synthetic tenants' rows and filled columns per table.
func BuildReport(ctx context.Context, db *sql.DB, s *Schema, f *Filler, tenantIDs []string) (*Report, error) {
	r := &Report{Tenants: tenantIDs}
	if err := db.QueryRowContext(ctx, "SELECT pg_size_pretty(pg_database_size(current_database()))").Scan(&r.DBSize); err != nil {
		return nil, err
	}
	for _, name := range s.SortedNames() {
		t := s.Tables[name]
		scope := f.scopeOf(name, 0)
		tc := &TableCoverage{Table: name, Columns: len(t.Columns)}
		r.Tables = append(r.Tables, tc)
		if scope == "" {
			tc.Scope = scopeGlobal
			_ = db.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) FROM %s", quoteIdent(name))).Scan(&tc.Rows)
			continue
		}
		tc.Scope = scopeTenant
		if !t.HasTenant {
			tc.Scope = scopeChild
		}
		parts := []string{"count(*)"}
		for _, c := range t.Columns {
			parts = append(parts, fmt.Sprintf("count(%s)", quoteIdent(c.Name)))
		}
		//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
		q := fmt.Sprintf("SELECT %s FROM %s x WHERE %s", strings.Join(parts, ", "), quoteIdent(name), scope)
		vals := make([]int64, len(parts))
		ptrs := make([]any, len(parts))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := db.QueryRowContext(ctx, q, pq.Array(tenantIDs)).Scan(ptrs...); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		tc.Rows = vals[0]
		for i, c := range t.Columns {
			if vals[i+1] > 0 {
				tc.Filled++
			} else {
				tc.EmptyCols = append(tc.EmptyCols, c.Name)
			}
		}
		if fr := f.Results[name]; fr != nil {
			switch {
			case fr.Before > 0 && fr.Inserted > 0:
				tc.FillSource = "api+filler"
			case fr.Before > 0:
				tc.FillSource = modAPI
			case fr.Inserted > 0:
				tc.FillSource = "filler"
			}
		}
	}
	for _, name := range s.SortedNames() {
		if fr := f.Results[name]; fr != nil {
			r.Filler = append(r.Filler, fr)
		}
	}
	r.Catalog = catalogCoverage(ctx, db, s)
	_ = eachRow(ctx, db, qSlow, nil, func(rows *sql.Rows) error {
		var q SlowQuery
		if err := rows.Scan(&q.MeanMs, &q.MaxMs, &q.Calls, &q.Query); err != nil {
			return err
		}
		r.SlowQueries = append(r.SlowQueries, q)
		return nil
	}) // pg_stat_statements may be off: the report then has no slow list
	r.TopTables, _ = queryStrings(ctx, db, qLargest)
	return r, nil
}

// WriteJSON writes the report as JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteMarkdown writes the per-table coverage summary.
func (r *Report) WriteMarkdown(w io.Writer) {
	var tenantTables, covered, cols, filled int
	for _, t := range r.Tables {
		if t.Scope == scopeGlobal {
			continue
		}
		tenantTables++
		cols += t.Columns
		filled += t.Filled
		if t.Rows > 0 {
			covered++
		}
	}
	_, _ = fmt.Fprintf(w, "# Seed coverage\n\nDatabase size: %s\n\n", r.DBSize)
	_, _ = fmt.Fprintf(w, "Tenant tables with rows: %d of %d. Columns with a value: %d of %d.\n\n", covered, tenantTables, filled, cols)
	_, _ = fmt.Fprintln(w, "| Table | Scope | Rows | Columns filled | Source | Empty columns |")
	_, _ = fmt.Fprintln(w, "|---|---|---:|---:|---|---|")
	sorted := append([]*TableCoverage(nil), r.Tables...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Table < sorted[j].Table })
	for _, t := range sorted {
		if t.Scope == scopeGlobal {
			continue
		}
		_, _ = fmt.Fprintf(w, "| %s | %s | %d | %d/%d | %s | %s |\n", t.Table, t.Scope, t.Rows, t.Filled, t.Columns, t.FillSource, strings.Join(t.EmptyCols, ", "))
	}
	_, _ = fmt.Fprintln(w, "\n## Platform-wide tables (row count, all tenants)")
	for _, t := range sorted {
		if t.Scope == scopeGlobal {
			_, _ = fmt.Fprintf(w, "- %s: %d\n", t.Table, t.Rows)
		}
	}
	r.writeCatalog(w)
	_, _ = fmt.Fprintln(w, "\n## Filler refusals")
	for _, fr := range r.Filler {
		if fr.Failed > 0 {
			_, _ = fmt.Fprintf(w, "- %s: %d refused, %d inserted: %s\n", fr.Table, fr.Failed, fr.Inserted, firstLine(fr.LastErr))
		}
	}
	_, _ = fmt.Fprintln(w, "\n## Slow statements (mean > 100 ms)")
	for _, q := range r.SlowQueries {
		_, _ = fmt.Fprintf(w, "- %.1f ms mean, %.1f ms max, %d calls: `%s`\n", q.MeanMs, q.MaxMs, q.Calls, strings.ReplaceAll(q.Query, "`", "'"))
	}
}

const (
	qSlow = `
SELECT round(mean_exec_time::numeric, 1)::float8, round(max_exec_time::numeric, 1)::float8, calls, left(regexp_replace(query, '\s+', ' ', 'g'), 400)
FROM pg_stat_statements
WHERE mean_exec_time > 100 AND query !~* '^(COPY|INSERT INTO|CREATE|ALTER|VACUUM|ANALYZE|SELECT count\(\*\), count)'
ORDER BY mean_exec_time DESC LIMIT 40`
	qLargest = `
SELECT c.relname || ' ' || pg_size_pretty(pg_total_relation_size(c.oid))
FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p')
ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 15`
)

// catalogCoverage counts rows and filled columns of the catalog and intel
// tables over the whole table (they are platform-wide).
func catalogCoverage(ctx context.Context, db *sql.DB, s *Schema) []*TableCoverage {
	out := make([]*TableCoverage, 0, len(catalogTables))
	for _, name := range catalogTables {
		t := s.Tables[name]
		if t == nil {
			continue
		}
		tc := &TableCoverage{Table: name, Scope: scopeGlobal, Columns: len(t.Columns)}
		out = append(out, tc)
		parts := []string{"count(*)"}
		for _, c := range t.Columns {
			parts = append(parts, fmt.Sprintf("count(%s)", quoteIdent(c.Name)))
		}
		vals := make([]int64, len(parts))
		ptrs := make([]any, len(parts))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		//nolint:gosec // G201: identifiers come from the catalog and are quoted
		if err := db.QueryRowContext(ctx, fmt.Sprintf("SELECT %s FROM %s", strings.Join(parts, ", "), quoteIdent(name))).Scan(ptrs...); err != nil {
			continue
		}
		tc.Rows = vals[0]
		for i, c := range t.Columns {
			if vals[i+1] > 0 {
				tc.Filled++
			} else {
				tc.EmptyCols = append(tc.EmptyCols, c.Name)
			}
		}
	}
	return out
}

func (r *Report) writeCatalog(w io.Writer) {
	if len(r.Catalog) == 0 {
		return
	}
	withRows := 0
	for _, t := range r.Catalog {
		if t.Rows > 0 {
			withRows++
		}
	}
	_, _ = fmt.Fprintf(w, "\n## Catalog and intel tables\n\nTables with rows: %d of %d.\n\n| Table | Rows | Columns filled | Empty columns |\n|---|---:|---:|---|\n", withRows, len(r.Catalog))
	for _, t := range r.Catalog {
		_, _ = fmt.Fprintf(w, "| %s | %d | %d/%d | %s |\n", t.Table, t.Rows, t.Filled, t.Columns, strings.Join(t.EmptyCols, ", "))
	}
}
