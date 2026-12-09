package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"
)

// Filler writes rows into every tenant-reachable table that the API steps left
// empty for the synthetic tenant. It is the fallback for tables without a
// write API: values come from the schema (types, CHECK enumerations, lengths,
// patterns, foreign keys), so the database still enforces every constraint and
// trigger, but no application validation runs. Each table's outcome is
// recorded for the coverage report.
type Filler struct {
	DB         *sql.DB
	S          *Schema
	Gen        *ValueGen
	TenantID   string
	TenantIDs  []string // every synthetic tenant (FKs to tenants may point at any of them)
	Rows       int      // base rows per table
	FillQueues bool
	TopUp      bool // add a maximal and an edge row to tables whose rows leave a column empty
	topUp      bool
	Log        func(format string, args ...any)

	Results map[string]*TableResult
	scopes  map[string]string // table -> SQL predicate (alias "x") selecting the tenant's rows, "" = global
}

// TableResult is what happened to one table.
type TableResult struct {
	Table    string `json:"table"`
	Scope    string `json:"scope"` // tenant, child, global, excluded
	Before   int64  `json:"before"`
	Inserted int    `json:"inserted"`
	Failed   int    `json:"failed"`
	Skipped  string `json:"skipped,omitempty"`
	LastErr  string `json:"last_error,omitempty"`
}

var reExcluded = regexp.MustCompile(`(^schema_migrations$|_queue$|^durable_jobs$|^ingest_jobs$|outbox|_leases?$|^sessions$|^admin_sessions$|^support_sessions$|_tokens$|challenges$|^tenants$|^users$|^admin_users$|^sensor_lookup_jobs$)`)

// Excluded reports tables the filler never writes, and why.
func (f *Filler) Excluded(t *Table) string {
	if !reExcluded.MatchString(t.Name) {
		return ""
	}
	if f.FillQueues && (strings.HasSuffix(t.Name, "_queue") || strings.Contains(t.Name, "jobs") || strings.Contains(t.Name, "outbox")) {
		return ""
	}
	switch {
	case t.Name == tblTenants || t.Name == tblUsers || t.Name == "admin_users":
		return "identity root: created through the API"
	case strings.Contains(t.Name, "session") || strings.HasSuffix(t.Name, "_tokens") || strings.HasSuffix(t.Name, "challenges"):
		return "credential/session material: only the sign-in flow creates it"
	default:
		return "work queue/lease: a background worker would execute the row"
	}
}

// Run fills every eligible table in foreign-key order.
func (f *Filler) Run(ctx context.Context) error {
	if f.TenantID == "" || f.TenantID == systemTenantID {
		return errors.New("the filler needs a synthetic tenant (never the system tenant)")
	}
	f.Results = map[string]*TableResult{}
	f.scopes = map[string]string{}
	order := topoOrder(f.S)
	for _, name := range order {
		f.scopeOf(name, 0)
	}
	if err := f.loadPools(ctx); err != nil {
		return err
	}
	for _, name := range order {
		t := f.S.Tables[name]
		res := &TableResult{Table: name}
		f.Results[name] = res
		if why := f.Excluded(t); why != "" {
			res.Scope, res.Skipped = "excluded", why
			continue
		}
		scope := f.scopes[name]
		switch {
		case scope == "":
			res.Scope, res.Skipped = scopeGlobal, "platform-wide table: not tenant data"
			continue
		case t.HasTenant:
			res.Scope = scopeTenant
		default:
			res.Scope = scopeChild
		}
		before, err := f.count(ctx, name)
		if err != nil {
			res.LastErr = err.Error()
			continue
		}
		res.Before = before
		target := f.target(t)
		switch {
		case before > 0 && f.TopUp && f.hasEmptyColumn(ctx, t):
			// API rows leave optional fields empty: one maximal and one
			// edge-case row fill them (once: a rerun finds no empty column)
			f.topUp = true
			f.fillTable(ctx, t, int(before), 2, res)
			f.topUp = false
		case before > 0:
			res.Skipped = "already has rows (API or earlier run)"
			continue
		case before >= int64(target):
			continue
		default:
			f.fillTable(ctx, t, int(before), target-int(before), res)
		}
		if f.Log != nil {
			f.Log("fill %-48s before=%d +%d failed=%d %s", name, before, res.Inserted, res.Failed, firstLine(res.LastErr))
		}
	}
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return Truncate(s, 160)
}

func (f *Filler) target(t *Table) int {
	n := f.Rows
	for _, c := range t.Columns {
		if len(c.Enum) > n {
			n = len(c.Enum)
		}
	}
	if fkCount(t) >= 2 && len(t.Columns) <= 8 {
		n *= 2 // link tables: fan-out
	}
	if n > 30 {
		n = 30
	}
	return n
}

func fkCount(t *Table) int { return len(t.FKs) }

// scopeOf returns the predicate (on alias x) selecting the synthetic tenant's
// rows of table name, following one NOT NULL foreign key to a tenant table
// for child tables. "" means the table is platform-wide.
func (f *Filler) scopeOf(name string, depth int) string {
	if s, ok := f.scopes[name]; ok {
		return s
	}
	t := f.S.Tables[name]
	if t == nil || depth > 4 {
		return ""
	}
	if name == tblTenants {
		f.scopes[name] = "x.id = ANY($1::uuid[])"
		return f.scopes[name]
	}
	if t.HasTenant {
		f.scopes[name] = "x.tenant_id = ANY($1::uuid[])"
		return f.scopes[name]
	}
	f.scopes[name] = "" // cycle guard
	for _, fk := range t.FKs {
		if fk.RefTable == name || len(fk.Cols) != 1 {
			continue
		}
		c := t.Col(fk.Cols[0])
		if c == nil || !c.NotNull {
			continue
		}
		ps := f.scopeOf(fk.RefTable, depth+1)
		if ps == "" {
			continue
		}
		pred := fmt.Sprintf("x.%s IN (SELECT x.%s FROM %s x WHERE %s)", quoteIdent(fk.Cols[0]), quoteIdent(fk.RefCols[0]), quoteIdent(fk.RefTable), ps)
		f.scopes[name] = pred
		return pred
	}
	return ""
}

func (f *Filler) count(ctx context.Context, name string) (int64, error) {
	var n int64
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
	q := fmt.Sprintf("SELECT count(*) FROM %s x WHERE %s", quoteIdent(name), f.scopes[name])
	err := f.DB.QueryRowContext(ctx, q, pq.Array([]string{f.TenantID})).Scan(&n)
	return n, err
}

func (f *Filler) loadPools(ctx context.Context) error {
	f.Gen.IDPools = map[string][]string{}
	for name, t := range f.S.Tables {
		if !t.HasTenant || t.Col("id") == nil || t.Col("id").UDT != udtUUID {
			continue
		}
		//nolint:gosec // G201: the table name comes from the catalog and is quoted
		ids, err := queryStrings(ctx, f.DB, fmt.Sprintf("SELECT id::text FROM %s WHERE tenant_id = $1 ORDER BY id LIMIT 50", quoteIdent(name)), f.TenantID)
		if err == nil {
			f.Gen.IDPools[name] = ids
		}
	}
	return nil
}

// parentWhere is the predicate (alias x, tenant $1) on the parent rows a
// foreign key of child may point at. A platform row (no tenant, e.g. a
// built-in role) is a valid parent only when the child row carries its own
// tenant_id: a child without one (a role's permission, a framework's
// control) belongs to whatever its parent belongs to, so a row under a
// platform parent would change the platform for every organization. Rows of
// the system tenant are never parents (the tenant is always the synthetic
// one, never the system tenant: Run refuses it).
func parentWhere(child, parent *Table, refScope string) (string, bool) {
	switch {
	case parent.HasTenant && child.HasTenant:
		return "(x.tenant_id = $1 OR x.tenant_id IS NULL)", true
	case parent.HasTenant:
		return "x.tenant_id = $1", true
	case refScope != "":
		return strings.ReplaceAll(refScope, "$1::uuid[]", "ARRAY[$1]::uuid[]"), true
	}
	return "true", false
}

// candidates returns parent key tuples a foreign key of child may point at.
func (f *Filler) candidates(ctx context.Context, child *Table, fk ForeignKey) ([][]string, error) {
	p := f.S.Tables[fk.RefTable]
	if p == nil {
		return nil, fmt.Errorf("unknown table %s", fk.RefTable)
	}
	cols := make([]string, len(fk.RefCols))
	for i, c := range fk.RefCols {
		cols[i] = "x." + quoteIdent(c) + "::text"
	}
	var where string
	args := []any{}
	switch {
	case fk.RefTable == tblTenants:
		where = "x.id = ANY($1::uuid[])"
		args = append(args, pq.Array([]string{f.TenantID}))
	case fk.RefTable == tblUsers || fk.RefTable == "admin_users":
		if fk.RefTable == tblUsers {
			where = "x.id IN (SELECT user_id FROM tenant_members WHERE tenant_id = $1)"
		} else {
			where = "x.email LIKE '%seedfull.example.com'"
		}
		if fk.RefTable == tblUsers {
			args = append(args, f.TenantID)
		}
	default:
		var bind bool
		if where, bind = parentWhere(child, p, f.scopes[fk.RefTable]); bind {
			args = append(args, f.TenantID)
		}
	}
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
	q := fmt.Sprintf("SELECT %s FROM %s x WHERE %s ORDER BY 1 LIMIT 200", strings.Join(cols, ", "), quoteIdent(fk.RefTable), where)
	rows, err := f.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out [][]string
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		tuple := make([]string, len(cols))
		ok := true
		for i, v := range vals {
			if !v.Valid {
				ok = false
			}
			tuple[i] = v.String
		}
		if ok {
			out = append(out, tuple)
		}
	}
	return out, rows.Err()
}

func (f *Filler) fillTable(ctx context.Context, t *Table, base, n int, res *TableResult) {
	// foreign-key candidates, loaded once (self references reload per row)
	cand := map[string][][]string{}
	for _, fk := range t.FKs {
		if fk.RefTable == t.Name {
			continue
		}
		c, err := f.candidates(ctx, t, fk)
		if err != nil {
			res.LastErr = "candidates " + fk.Name + ": " + err.Error()
		}
		cand[fk.Name] = c
	}
	for i := 0; i < n; i++ {
		row := base + i
		style := StyleEdge
		switch {
		case row == 0, f.topUp && i == 0:
			style = StyleMax
		case row == 1 && !f.topUp:
			style = StyleMin
		}
		var lastErr error
		ok := false
		for attempt := 0; attempt < 6 && !ok; attempt++ {
			lastErr = f.insertRow(ctx, t, row, attempt, style, cand)
			ok = lastErr == nil
		}
		if ok {
			res.Inserted++
		} else {
			res.Failed++
			res.LastErr = lastErr.Error()
			if res.Failed >= 3 && res.Inserted == 0 {
				return // the same refusal every time: stop early
			}
		}
	}
}

// errNoParent means a NOT NULL foreign key has nothing to point at.
var errNoParent = errors.New("no parent row for a NOT NULL foreign key")

// fkValues picks the parent row of every foreign key (nil for an optional
// key on minimal rows or late attempts).
func (f *Filler) fkValues(ctx context.Context, t *Table, row, attempt int, style Style, cand map[string][][]string) (map[string]any, error) {
	vals := map[string]any{}
	for fi, fk := range t.FKs {
		tuples := cand[fk.Name]
		if fk.RefTable == t.Name {
			c, err := f.candidates(ctx, t, fk)
			if err != nil {
				return nil, err
			}
			tuples = c
		}
		// MATCH SIMPLE: one NULL column switches the check off, so a composite
		// (tenant_id, parent_id) key is optional when parent_id is nullable.
		optional := false
		for _, cn := range fk.Cols {
			if c := t.Col(cn); c != nil && !c.NotNull && cn != colTenantID {
				optional = true
			}
		}
		if len(tuples) == 0 || (optional && (style == StyleMin || attempt >= 3)) {
			if !optional {
				return nil, fmt.Errorf("%w: %s -> %s", errNoParent, fk.Name, fk.RefTable)
			}
			for _, cn := range fk.Cols {
				if _, done := vals[cn]; !done && cn != colTenantID && !t.Col(cn).NotNull {
					vals[cn] = nil
				}
			}
			continue
		}
		// self reference: the newest row is the parent (deep nesting)
		pick := tuples[(row*7+fi*3+attempt)%len(tuples)]
		if fk.RefTable == t.Name {
			pick = tuples[len(tuples)-1]
		}
		for k, cn := range fk.Cols {
			if _, done := vals[cn]; !done && cn != colTenantID {
				vals[cn] = pick[k]
			}
		}
	}
	return vals, nil
}

func (f *Filler) insertRow(ctx context.Context, t *Table, row, attempt int, style Style, cand map[string][][]string) error {
	vals, err := f.fkValues(ctx, t, row, attempt, style, cand)
	if err != nil {
		return err
	}
	cols := make([]string, 0, len(t.Columns))
	args := make([]any, 0, len(t.Columns))
	ph := make([]string, 0, len(t.Columns))
	systemKind := hasSystemFlag(t)
	for _, c := range t.Columns {
		if c.Generated {
			continue
		}
		var v any
		switch {
		case c.Name == colTenantID:
			v = f.TenantID
		case hasKey(vals, c.Name):
			v = vals[c.Name]
		case c.HasDef && (c.Name == "id" || strings.HasPrefix(c.Default, "nextval(")):
			continue
		case c.HasDef && attempt >= 2:
			continue // later attempts trust the column default
		default:
			v = f.Gen.Value(Gen{Table: t.Name, Col: c, Row: row, Attempt: attempt, Style: style, Enums: f.S.Enums, SystemKind: systemKind})
		}
		if v == nil && c.NotNull && c.HasDef {
			continue
		}
		cols = append(cols, quoteIdent(c.Name))
		args = append(args, v)
		ph = append(ph, fmt.Sprintf("$%d::%s", len(args), castType(c)))
	}
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
	q := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", quoteIdent(t.Name), strings.Join(cols, ", "), strings.Join(ph, ", "))
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err = f.DB.ExecContext(cctx, q, args...)
	return err
}

// hasSystemFlag reports whether t has a column marking a row as a system or
// built-in row.
func hasSystemFlag(t *Table) bool {
	for _, c := range t.Columns {
		if c.UDT == udtBool && reSystemFlag.MatchString(c.Name) {
			return true
		}
	}
	return false
}

func castType(c *Column) string {
	if strings.HasPrefix(c.Type, "character varying") || strings.HasPrefix(c.Type, "character(") {
		return kText
	}
	return c.Type
}

// topoOrder sorts tables so parents come before children; cycles are broken
// alphabetically (nullable FKs then take NULL or later rows).
func topoOrder(s *Schema) []string {
	names := s.SortedNames()
	deps := map[string]map[string]bool{}
	for _, n := range names {
		deps[n] = map[string]bool{}
		for _, fk := range s.Tables[n].FKs {
			if fk.RefTable != n && s.Tables[fk.RefTable] != nil {
				deps[n][fk.RefTable] = true
			}
		}
	}
	out := make([]string, 0, len(names))
	done := map[string]bool{}
	for len(out) < len(names) {
		progressed := false
		for _, n := range names {
			if done[n] {
				continue
			}
			ready := true
			for d := range deps[n] {
				if !done[d] {
					ready = false
					break
				}
			}
			if ready {
				done[n] = true
				out = append(out, n)
				progressed = true
			}
		}
		if !progressed {
			// break a cycle: the remaining table with the fewest open deps
			rest := []string{}
			for _, n := range names {
				if !done[n] {
					rest = append(rest, n)
				}
			}
			sort.SliceStable(rest, func(i, j int) bool { return openDeps(deps[rest[i]], done) < openDeps(deps[rest[j]], done) })
			done[rest[0]] = true
			out = append(out, rest[0])
		}
	}
	return out
}

func openDeps(d map[string]bool, done map[string]bool) int {
	n := 0
	for k := range d {
		if !done[k] {
			n++
		}
	}
	return n
}

func hasKey(m map[string]any, k string) bool { _, ok := m[k]; return ok }

// hasEmptyColumn reports whether some column of t holds no value in the tenant.
func (f *Filler) hasEmptyColumn(ctx context.Context, t *Table) bool {
	parts := make([]string, 0, len(t.Columns))
	for _, c := range t.Columns {
		parts = append(parts, fmt.Sprintf("count(%s) = 0", quoteIdent(c.Name)))
	}
	var empty bool
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; the tenant is a bind argument
	q := fmt.Sprintf("SELECT %s FROM %s x WHERE %s", strings.Join(parts, " OR "), quoteIdent(t.Name), f.scopes[t.Name])
	if err := f.DB.QueryRowContext(ctx, q, pq.Array([]string{f.TenantID})).Scan(&empty); err != nil {
		return false
	}
	return empty
}
