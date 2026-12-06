package main

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lib/pq"
)

// Column is one column of a table, as the seeder needs it.
type Column struct {
	Name      string
	Type      string // format_type, e.g. "character varying(255)", "text[]"
	UDT       string // pg_type name, e.g. "varchar", "_text", "user_status"
	NotNull   bool
	HasDef    bool
	Default   string
	Generated bool // GENERATED ALWAYS AS ... or identity ALWAYS
	MaxLen    int  // varchar(n)/char(n) length, 0 when unbounded

	// Derived from CHECK constraints.
	Enum    []string // allowed values (col = ANY(ARRAY[...]) / IN (...))
	CheckMx int      // length(col) <= n
	Min     *float64 // col >= n
	Max     *float64 // col <= n
	Pattern string   // col ~ 'regex'
	Subset  bool     // array column: col <@ ARRAY[Enum]
}

// ForeignKey is one (possibly composite) foreign key.
type ForeignKey struct {
	Name     string
	Cols     []string
	RefTable string
	RefCols  []string
}

// Table is one ordinary or partitioned (parent) table in public.
type Table struct {
	Name        string
	Columns     []*Column
	FKs         []ForeignKey
	Uniques     [][]string
	PK          []string
	Partitioned bool
	HasTenant   bool
	Checks      []string
}

// Col returns the named column or nil.
func (t *Table) Col(name string) *Column {
	for _, c := range t.Columns {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Schema is the introspected public schema.
type Schema struct {
	Tables map[string]*Table
	Enums  map[string][]string // pg enum type -> labels
}

// SortedNames returns the table names in a stable order.
func (s *Schema) SortedNames() []string {
	out := make([]string, 0, len(s.Tables))
	for n := range s.Tables {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// eachRow runs q and calls scan for every row; it closes the rows and
// reports the iteration error.
func eachRow(ctx context.Context, db *sql.DB, q string, args []any, scan func(*sql.Rows) error) error {
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

const (
	qTables = `
SELECT c.relname, c.relkind = 'p'
FROM pg_class c
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p') AND NOT c.relispartition`
	qColumns = `
SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod), t.typname, a.attnotnull, a.atthasdef,
       COALESCE(pg_get_expr(d.adbin, d.adrelid), ''), a.attgenerated <> '' OR a.attidentity = 'a',
       CASE WHEN t.typname IN ('varchar','bpchar') AND a.atttypmod > 4 THEN a.atttypmod - 4 ELSE 0 END
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_type t ON t.oid = a.atttypid
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r','p') AND NOT c.relispartition
  AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY c.relname, a.attnum`
	qEnums       = `SELECT t.typname, e.enumlabel FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid ORDER BY t.typname, e.enumsortorder`
	qConstraints = `
SELECT c.relname, con.conname, con.contype::text, pg_get_constraintdef(con.oid),
       ARRAY(SELECT a.attname FROM unnest(con.conkey) WITH ORDINALITY k(n, o) JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.n ORDER BY k.o)::text[],
       COALESCE(rc.relname, ''),
       ARRAY(SELECT a.attname FROM unnest(COALESCE(con.confkey, '{}'::int2[])) WITH ORDINALITY k(n, o) JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.n ORDER BY k.o)::text[]
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
LEFT JOIN pg_class rc ON rc.oid = con.confrelid
WHERE c.relnamespace = 'public'::regnamespace AND con.contype IN ('c','f','u','p') AND NOT c.relispartition
ORDER BY c.relname, con.conname`
	// Unique indexes (incl. partial ones) also bound how many rows a table takes.
	qUniqueIdx = `
SELECT c.relname,
       ARRAY(SELECT a.attname FROM unnest(i.indkey) k(n) JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.n)::text[]
FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid
WHERE c.relnamespace = 'public'::regnamespace AND i.indisunique AND NOT i.indisprimary`
)

// LoadSchema reads tables, columns, constraints and enum types of the public schema.
func LoadSchema(ctx context.Context, db *sql.DB) (*Schema, error) {
	s := &Schema{Tables: map[string]*Table{}, Enums: map[string][]string{}}
	err := eachRow(ctx, db, qTables, nil, func(r *sql.Rows) error {
		t := &Table{}
		if err := r.Scan(&t.Name, &t.Partitioned); err != nil {
			return err
		}
		s.Tables[t.Name] = t
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("tables: %w", err)
	}
	err = eachRow(ctx, db, qColumns, nil, func(r *sql.Rows) error {
		var tn string
		col := &Column{}
		if err := r.Scan(&tn, &col.Name, &col.Type, &col.UDT, &col.NotNull, &col.HasDef, &col.Default, &col.Generated, &col.MaxLen); err != nil {
			return err
		}
		if t := s.Tables[tn]; t != nil {
			t.Columns = append(t.Columns, col)
			t.HasTenant = t.HasTenant || col.Name == colTenantID
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("columns: %w", err)
	}
	err = eachRow(ctx, db, qEnums, nil, func(r *sql.Rows) error {
		var tn, l string
		if err := r.Scan(&tn, &l); err != nil {
			return err
		}
		s.Enums[tn] = append(s.Enums[tn], l)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("enums: %w", err)
	}
	err = eachRow(ctx, db, qConstraints, nil, func(r *sql.Rows) error {
		var tn, name, typ, def, ref string
		var cols, refCols []string
		if err := r.Scan(&tn, &name, &typ, &def, pq.Array(&cols), &ref, pq.Array(&refCols)); err != nil {
			return err
		}
		if t := s.Tables[tn]; t != nil {
			t.addConstraint(name, typ, def, ref, cols, refCols)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("constraints: %w", err)
	}
	err = eachRow(ctx, db, qUniqueIdx, nil, func(r *sql.Rows) error {
		var tn string
		var cols []string
		if err := r.Scan(&tn, pq.Array(&cols)); err != nil {
			return err
		}
		if t := s.Tables[tn]; t != nil && len(cols) > 0 {
			t.Uniques = append(t.Uniques, cols)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("unique indexes: %w", err)
	}
	return s, nil
}

func (t *Table) addConstraint(name, typ, def, ref string, cols, refCols []string) {
	switch typ {
	case "f":
		t.FKs = append(t.FKs, ForeignKey{Name: name, Cols: cols, RefTable: ref, RefCols: refCols})
	case "u":
		t.Uniques = append(t.Uniques, cols)
	case "p":
		t.PK = cols
		t.Uniques = append(t.Uniques, cols)
	case "c":
		t.Checks = append(t.Checks, def)
		applyCheck(t, def)
	}
}

var (
	reAnyArray = regexp.MustCompile(`\(\(?\(?([a-z_][a-z0-9_]*)\)?(?:::text)?\)? = ANY \(`)
	reInList   = regexp.MustCompile(`\(?\(?([a-z_][a-z0-9_]*)\)?(?:::text)? IN \(`)
	reSubset   = regexp.MustCompile(`\(\(?([a-z_][a-z0-9_]*)\)? <@ (ARRAY\[[^\]]*\])`)
	reEqLit    = regexp.MustCompile(`^CHECK \(\(\(?([a-z_][a-z0-9_]*)\)?(?:::text)? = '([^']*)'::`)
	reQuoted   = regexp.MustCompile(`'((?:[^']|'')*)'::`)
	reLenMax   = regexp.MustCompile(`(?:char_)?length\(\(?([a-z_][a-z0-9_]*)\)?(?:::text)?\) <= (\d+)`)
	reRange    = regexp.MustCompile(`\(\(?([a-z_][a-z0-9_]*)\)? (>=|<=|>|<) \(?'?(-?\d+(?:\.\d+)?)'?(?:::[a-z ]+)?\)?\)`)
	reRegex    = regexp.MustCompile(`\(\(?([a-z_][a-z0-9_]*)\)?(?:::text)? ~\*? '((?:[^']|'')*)'::text\)`)
)

// applyCheck derives column hints from one CHECK constraint definition. Only
// simple shapes are understood; anything else is left to the database to
// enforce (the filler retries with other values and records the refusal).
func applyCheck(t *Table, def string) {
	applyEnumCheck(t, def)
	applyBoundsCheck(t, def)
	if m := reRegex.FindStringSubmatch(def); m != nil {
		if c := t.Col(m[1]); c != nil && c.Pattern == "" {
			c.Pattern = strings.ReplaceAll(m[2], "''", "'")
		}
	}
}

// applyEnumCheck reads col = ANY (ARRAY['a', 'b']), col IN ('a', 'b'),
// col <@ ARRAY[...] and col = 'a'.
func applyEnumCheck(t *Table, def string) {
	for _, re := range []*regexp.Regexp{reAnyArray, reInList} {
		if m := re.FindStringSubmatchIndex(def); m != nil {
			col := def[m[2]:m[3]]
			rest := def[m[1]:]
			end := matchingParen(rest)
			qs := reQuoted.FindAllStringSubmatch(rest[:end], -1)
			vals := make([]string, 0, len(qs))
			for _, q := range qs {
				vals = append(vals, strings.ReplaceAll(q[1], "''", "'"))
			}
			// Only a whole-constraint enumeration (possibly "col IS NULL OR ...") counts.
			if c := t.Col(col); c != nil && len(vals) > 0 && !strings.Contains(def, "CASE") && strings.Count(def, " = ANY ")+strings.Count(def, " IN (") == 1 {
				c.Enum = dedupe(vals)
			}
		}
	}
	if m := reSubset.FindStringSubmatch(def); m != nil {
		if c := t.Col(m[1]); c != nil && len(c.Enum) == 0 {
			for _, q := range reQuoted.FindAllStringSubmatch(m[2], -1) {
				c.Enum = append(c.Enum, q[1])
			}
			c.Subset = true
		}
	}
	if m := reEqLit.FindStringSubmatch(def); m != nil && !strings.Contains(def, " OR ") && !strings.Contains(def, " AND ") {
		if c := t.Col(m[1]); c != nil && len(c.Enum) == 0 {
			c.Enum = []string{m[2]}
		}
	}
}

// applyBoundsCheck reads length(col) <= n and numeric ranges.
func applyBoundsCheck(t *Table, def string) {
	for _, m := range reLenMax.FindAllStringSubmatch(def, -1) {
		if c := t.Col(m[1]); c != nil {
			n, _ := strconv.Atoi(m[2])
			if c.CheckMx == 0 || n < c.CheckMx {
				c.CheckMx = n
			}
		}
	}
	if !strings.Contains(def, " OR ") {
		for _, m := range reRange.FindAllStringSubmatch(def, -1) {
			c := t.Col(m[1])
			if c == nil {
				continue
			}
			v, err := strconv.ParseFloat(m[3], 64)
			if err != nil {
				continue
			}
			switch m[2] {
			case ">=":
				c.Min = &v
			case ">":
				w := v + 1
				c.Min = &w
			case "<=":
				c.Max = &v
			case "<":
				w := v - 1
				c.Max = &w
			}
		}
	}
}

func matchingParen(s string) int {
	depth := 1
	inQ := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			inQ = !inQ
		case '(':
			if !inQ {
				depth++
			}
		case ')':
			if !inQ {
				depth--
				if depth == 0 {
					return i
				}
			}
		}
	}
	return len(s)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func quoteIdent(s string) string { return pq.QuoteIdentifier(s) }

// queryStrings returns the first column of every row as text.
func queryStrings(ctx context.Context, db *sql.DB, q string, args ...any) ([]string, error) {
	var out []string
	err := eachRow(ctx, db, q, args, func(r *sql.Rows) error {
		var v sql.NullString
		if err := r.Scan(&v); err != nil {
			return err
		}
		if v.Valid {
			out = append(out, v.String)
		}
		return nil
	})
	return out, err
}
