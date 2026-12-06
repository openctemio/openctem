package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/lib/pq"
)

// VolumeTarget is one bulk table and its row count at scale 1.
type VolumeTarget struct {
	Table string
	Rows  int
}

// volumeTargets are prod-like row counts for one large organization. Parents
// come before children; the filler first gives every other table a few rows.
var volumeTargets = []VolumeTarget{
	{tblAssets, 50000},
	{"asset_services", 30000},
	{"asset_technologies", 30000},
	{"scans", 1000},
	{"scan_runs", 5000},
	{tblFindings, 500000},
	{"finding_comments", 20000},
	{"finding_activities", 100000},
	{"audit_logs", 100000},
	{"notifications", 10000},
}

// MinFreeDiskGB stops the volume profile before the host runs short.
var MinFreeDiskGB = 27.0

func freeDiskGB(path string) float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return math.Inf(1)
	}
	return float64(st.Bavail) * float64(st.Bsize) / (1 << 30)
}

func runVolume(ctx context.Context, db *sql.DB, o *ProfileOptions, logf func(string, ...any)) error {
	tid, err := tenantGuard(ctx, db, o.VolumeSlug)
	if err != nil {
		return err
	}
	srcID, err := tenantGuard(ctx, db, o.TenantSlug)
	if err != nil {
		return err
	}
	s, err := LoadSchema(ctx, db)
	if err != nil {
		return err
	}
	gen := &ValueGen{Seed: o.Seed, Now: time.Now().UTC().Truncate(time.Hour), Vocab: loadVocab(ctx, db, s)}
	f := &Filler{DB: db, S: s, Gen: gen, TenantID: tid, TenantIDs: []string{tid}, Rows: 3, Log: logf}
	if err := f.Run(ctx); err != nil {
		return err
	}
	for _, vt := range volumeTargets {
		t := s.Tables[vt.Table]
		if t == nil {
			logf("volume: table %s not in schema, skipped", vt.Table)
			continue
		}
		want := int(float64(vt.Rows) * o.Scale)
		have, err := f.count(ctx, vt.Table)
		if err != nil {
			return err
		}
		start := time.Now()
		if err := f.clone(ctx, t, srcID, int(have), want-int(have), logf); err != nil {
			logf("volume %s: %v", vt.Table, err)
			if strings.Contains(err.Error(), "disk") {
				return err
			}
		}
		logf("volume %-24s %d -> %d rows in %s (free disk %.1f GB)", vt.Table, have, want, time.Since(start).Round(time.Second), freeDiskGB("/"))
	}
	_, _ = db.ExecContext(ctx, "ANALYZE")
	return runReport(ctx, db, o, f, logf)
}

// templateFilter leaves out template rows a clone would collide on through an
// expression unique index the schema reader does not model.
var templateFilter = map[string]string{
	tblFindings: "NOT (tpl0.source = 'bug_bounty' AND tpl0.metadata ? 'bounty_report')",
}

// cloner builds the INSERT ... SELECT that copies template rows of one table.
type cloner struct {
	f       *Filler
	t       *Table
	args    []any
	pools   map[string]string // "table.col" -> placeholder of the id array, or sqlNull
	sizes   map[string]int    // placeholder -> pool size
	vary    map[string]string // column -> how it is varied: text, uuid, int, time, fkseq, bint
	fkCol   map[string]ForeignKey
	maxRows int // -1: unlimited
}

func (c *cloner) param(v any) string {
	c.args = append(c.args, v)
	return fmt.Sprintf("$%d", len(c.args))
}

// planUnique picks, for every unique key, one column that varies per row.
func (c *cloner) planUnique() error {
	for _, set := range c.t.Uniques {
		cols := []string{}
		for _, cn := range set {
			if cn != colTenantID && cn != "id" {
				cols = append(cols, cn)
			}
		}
		if len(cols) == 0 || c.anyVaried(cols) {
			continue
		}
		if c.varyFree(cols) {
			continue
		}
		if !c.varyByParent(cols) {
			return fmt.Errorf("a unique key of %s (%s) cannot be varied: skipped", c.t.Name, strings.Join(cols, ", "))
		}
	}
	return nil
}

func (c *cloner) anyVaried(cols []string) bool {
	for _, cn := range cols {
		if c.vary[cn] != "" {
			return true
		}
	}
	return false
}

// varyFree varies a free text, uuid, unbounded integer or timestamp column.
func (c *cloner) varyFree(cols []string) bool {
	for _, cn := range cols {
		col := c.t.Col(cn)
		if col == nil || c.fkCol[cn].Name != "" || len(col.Enum) > 0 || col.Pattern != "" {
			continue
		}
		switch {
		case col.UDT == kText || col.UDT == "varchar":
			c.vary[cn] = "text"
		case col.UDT == udtUUID:
			c.vary[cn] = udtUUID
		case isIntType(col.UDT) && col.Max == nil:
			c.vary[cn] = kInt
		case col.UDT == udtTimestamptz || col.UDT == udtTimestamp:
			c.vary[cn] = kTime
		default:
			continue
		}
		return true
	}
	return false
}

// varyByParent walks the parents in order (one child each), and a bounded
// integer of the same key, when there is one, multiplies the room.
func (c *cloner) varyByParent(cols []string) bool {
	fk := ""
	for _, cn := range cols {
		if c.fkCol[cn].Name != "" {
			fk = cn
			break
		}
	}
	if fk == "" {
		return false
	}
	c.vary[fk] = varyFKSeq
	room := 1
	for _, cn := range cols {
		if col := c.t.Col(cn); col != nil && cn != fk && isIntType(col.UDT) && col.Max != nil && c.fkCol[cn].Name == "" {
			c.vary[cn] = "bint"
			lo := 0.0
			if col.Min != nil {
				lo = *col.Min
			}
			room = int(*col.Max-lo) + 1
			break
		}
	}
	c.vary[fk+"#room"] = fmt.Sprint(room)
	return true
}

// fkExpr remaps a foreign key column to the volume tenant's rows.
func (c *cloner) fkExpr(ctx context.Context, col *Column, fk ForeignKey) (string, error) {
	q := "tpl." + quoteIdent(col.Name)
	switch fk.RefTable {
	case tblTenants:
		return "$1::uuid", nil
	case c.t.Name:
		if col.NotNull {
			return "", fmt.Errorf("self reference %s is NOT NULL", col.Name)
		}
		return sqlNull, nil
	}
	p := c.f.S.Tables[fk.RefTable]
	tenantData := p != nil && (p.HasTenant || fk.RefTable == tblUsers || c.f.scopes[fk.RefTable] != "")
	if !tenantData {
		return q, nil // platform-wide parent: keep
	}
	refCol := fk.RefCols[indexOf(fk.Cols, col.Name)]
	key := fk.RefTable + "." + refCol
	ph, ok := c.pools[key]
	if !ok {
		vals, err := c.f.pool(ctx, fk.RefTable, refCol)
		if err != nil {
			return "", err
		}
		ph = sqlNull
		if len(vals) > 0 {
			ph = c.param(pq.Array(vals))
			c.sizes[ph] = len(vals)
		}
		c.pools[key] = ph
	}
	if ph == sqlNull {
		if col.NotNull {
			return "", fmt.Errorf("no %s rows in the volume tenant for %s", fk.RefTable, col.Name)
		}
		return sqlNull, nil
	}
	cast := castType(col)
	var e string
	if c.vary[col.Name] == varyFKSeq {
		e = fmt.Sprintf("(%s::text[])[1 + (g %% %d)]::%s", ph, c.sizes[ph], cast)
		room := 1
		_, _ = fmt.Sscan(c.vary[col.Name+"#room"], &room)
		if limit := c.sizes[ph] * room; c.maxRows < 0 || limit < c.maxRows {
			c.maxRows = limit
		}
		c.vary[col.Name+"#n"] = fmt.Sprint(c.sizes[ph])
	} else {
		// skewed: a few parents get most children, as in real estates
		e = fmt.Sprintf("(%s::text[])[1 + floor(power((abs(hashtext(g::text || %s)) %% 100000) / 100000.0, 2) * %d)::int]::%s",
			ph, pqString(col.Name), c.sizes[ph], cast)
	}
	return fmt.Sprintf("CASE WHEN %s IS NULL THEN NULL ELSE %s END", q, e), nil
}

// expr returns the SELECT expression of one column.
func (c *cloner) expr(ctx context.Context, col *Column) (string, error) {
	q := "tpl." + quoteIdent(col.Name)
	switch {
	case col.Name == colTenantID:
		return "$1::uuid", nil
	case col.Name == "id" && col.UDT == udtUUID:
		return fmt.Sprintf("md5('%d/%s/' || g)::uuid", c.f.Gen.Seed, c.t.Name), nil
	case c.fkCol[col.Name].Name != "":
		return c.fkExpr(ctx, col, c.fkCol[col.Name])
	}
	switch c.vary[col.Name] {
	case "text":
		lim := col.MaxLen
		if col.CheckMx > 0 && (lim == 0 || col.CheckMx < lim) {
			lim = col.CheckMx
		}
		if lim == 0 {
			lim = 100000
		}
		return fmt.Sprintf("left(%s, %d) || '-v' || g", q, max(lim-14, 1)), nil
	case udtUUID:
		return fmt.Sprintf("md5('%s/%s/' || g)::uuid", c.t.Name, col.Name), nil
	case kInt:
		return fmt.Sprintf("%s + g", q), nil
	case kTime:
		return fmt.Sprintf("%s - (g * interval '1 minute')", q), nil
	case "bint":
		lo := 0.0
		if col.Min != nil {
			lo = *col.Min
		}
		n := 1
		for k, v := range c.vary {
			if strings.HasSuffix(k, "#n") && v != "" {
				_, _ = fmt.Sscan(v, &n)
			}
		}
		return fmt.Sprintf("(%d + ((g / %d) %% %d))::%s", int(lo), n, int(*col.Max-lo)+1, col.Type), nil
	}
	if (col.UDT == udtTimestamptz || col.UDT == kDate) && !c.t.Partitioned {
		e := fmt.Sprintf("%s - ((abs(hashtext(g::text)) %% 720) * interval '1 day')", q)
		if col.UDT == kDate {
			e = "(" + e + ")::date"
		}
		return e, nil
	}
	return q, nil
}

// clone copies n rows into the volume tenant, taking the full tenant's rows of
// the same table as templates (API-made rows keep their realistic shape; the
// database checks every constraint and trigger again). Foreign keys are
// remapped to the volume tenant's own rows, one column of every unique key
// varies per row and timestamps spread over two years.
func (f *Filler) clone(ctx context.Context, t *Table, srcTenant string, base, n int, logf func(string, ...any)) error {
	if n <= 0 {
		return nil
	}
	c := &cloner{f: f, t: t, args: []any{f.TenantID, srcTenant}, pools: map[string]string{}, sizes: map[string]int{},
		vary: map[string]string{}, fkCol: map[string]ForeignKey{}, maxRows: -1}
	for _, fk := range t.FKs {
		for _, cn := range fk.Cols {
			if cn != colTenantID {
				c.fkCol[cn] = fk
			}
		}
	}
	if err := c.planUnique(); err != nil {
		return err
	}
	// the parents walked in order come first, so their sizes are known
	cols, exprs := []string{}, []string{}
	ordered := append([]*Column(nil), t.Columns...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return c.vary[ordered[i].Name] == varyFKSeq && c.vary[ordered[j].Name] != varyFKSeq
	})
	for _, col := range ordered {
		if col.Generated || strings.HasPrefix(col.Default, "nextval(") {
			continue
		}
		e, err := c.expr(ctx, col)
		if err != nil {
			return err
		}
		cols = append(cols, quoteIdent(col.Name))
		exprs = append(exprs, e)
	}
	if c.maxRows >= 0 && base+n > c.maxRows {
		n = c.maxRows - base
	}
	filter := "true"
	if fl, ok := templateFilter[t.Name]; ok {
		filter = fl
	}
	scope := strings.ReplaceAll(f.scopes[t.Name], "x.", "tpl0.")
	scope = strings.ReplaceAll(scope, "ANY($1::uuid[])", "ANY(ARRAY[$2::uuid])")
	var ntpl int
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
	cq := fmt.Sprintf("SELECT count(*) FROM %s tpl0 WHERE %s AND %s AND $1::uuid IS NOT NULL", quoteIdent(t.Name), scope, filter)
	if err := f.DB.QueryRowContext(ctx, cq, f.TenantID, srcTenant).Scan(&ntpl); err != nil {
		return fmt.Errorf("templates: %w", err)
	}
	if ntpl == 0 && srcTenant != f.TenantID {
		// nothing in the full tenant: the volume tenant's own filler rows are the templates
		return f.clone(ctx, t, f.TenantID, base, n, logf)
	}
	if ntpl == 0 {
		return fmt.Errorf("no template rows of %s", t.Name)
	}
	lo, hi := c.param(0), c.param(0)
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; values are bind arguments
	sqlText := fmt.Sprintf(`WITH tpl AS (
  SELECT tpl0.*, row_number() OVER (ORDER BY tpl0.ctid) AS rn__ FROM %[1]s tpl0 WHERE %[2]s AND %[3]s)
INSERT INTO %[1]s (%[4]s)
SELECT %[5]s FROM generate_series(%[6]s::int, %[7]s::int) g JOIN tpl ON tpl.rn__ = 1 + (g %% %[8]d)
ON CONFLICT DO NOTHING`,
		quoteIdent(t.Name), scope, filter, strings.Join(cols, ", "), strings.Join(exprs, ", "), lo, hi, ntpl)
	return c.run(ctx, sqlText, base, n, logf)
}

func (c *cloner) run(ctx context.Context, sqlText string, base, n int, logf func(string, ...any)) error {
	const batch = 5000
	for done := 0; done < n; done += batch {
		if free := freeDiskGB("/"); free < MinFreeDiskGB {
			return fmt.Errorf("disk: %.1f GB free < %.0f GB, stopping", free, MinFreeDiskGB)
		}
		a := append([]any(nil), c.args...)
		a[len(a)-2] = base + done + 1
		a[len(a)-1] = base + min(done+batch, n)
		cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		_, err := c.f.DB.ExecContext(cctx, sqlText, a...)
		cancel()
		if err != nil {
			return err
		}
		if logf != nil && (done/batch)%10 == 0 {
			logf("  %s %d/%d", c.t.Name, min(done+batch, n), n)
		}
	}
	return nil
}

func (f *Filler) pool(ctx context.Context, table, col string) ([]string, error) {
	where := fmt.Sprintf("x.tenant_id = '%s'", f.TenantID)
	switch {
	case table == tblUsers:
		where = fmt.Sprintf("x.id IN (SELECT user_id FROM tenant_members WHERE tenant_id = '%s')", f.TenantID)
	case !f.S.Tables[table].HasTenant:
		where = strings.ReplaceAll(f.scopes[table], "$1::uuid[]", fmt.Sprintf("ARRAY['%s']::uuid[]", f.TenantID))
	}
	//nolint:gosec // G201: identifiers come from the catalog and are quoted; the tenant id was read from the database
	return queryStrings(ctx, f.DB, fmt.Sprintf("SELECT x.%s::text FROM %s x WHERE %s LIMIT 200000", quoteIdent(col), quoteIdent(table), where))
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return 0
}

func pqString(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
