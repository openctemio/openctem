package postgres

import (
	"context"
	"database/sql"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The marks of the prepared figures (docs/specs/prepared-cve-figures.md,
// "What marks an asset"): every write that can change a figure marks its
// asset, and an input without a mark fails here.

const (
	markDashboard = 1
	markAsset     = 2
	markCVE       = 64
	markLastSeen  = 128
)

type markFixture struct {
	db      *sql.DB
	tenant  shared.ID
	asset   shared.ID
	other   shared.ID // a second asset of the same tenant
	finding shared.ID // on asset, with a CVE
}

func newMarkFixture(ctx context.Context, t *testing.T, db *sql.DB) markFixture {
	t.Helper()
	f := markFixture{db: db, tenant: seedTestTenant(ctx, t, db)}
	f.asset = seedOwnedAsset(ctx, t, db, f.tenant, nil)
	f.other = seedOwnedAsset(ctx, t, db, f.tenant, nil)
	f.finding = f.seedFinding(ctx, t, "CVE-2026-0001")
	return f
}

func (f markFixture) seedFinding(ctx context.Context, t *testing.T, cve string) shared.ID {
	t.Helper()
	id := seedFactFinding(ctx, t, f.db, f.tenant, factFinding{asset: &f.asset, severity: "high", priority: "P1",
		status: "new", slaStatus: "on_track", source: "sca", detectedAgo: "1 day"})
	if cve != "" {
		f.exec(ctx, t, `UPDATE findings SET cve_id = $3 WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), id.String(), cve)
	}
	clearDirty(ctx, t, f.db, f.tenant)
	return id
}

func (f markFixture) exec(ctx context.Context, t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := f.db.ExecContext(ctx, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// marks returns the reasons marked per asset, OR-ed, and clears the queue.
func (f markFixture) marks(ctx context.Context, t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	for row := range dirtyRows(ctx, t, f.db, f.tenant) {
		out[row.asset] |= row.reasons
	}
	clearDirty(ctx, t, f.db, f.tenant)
	return out
}

func (f markFixture) updateFinding(ctx context.Context, t *testing.T, id shared.ID, set string) {
	t.Helper()
	f.exec(ctx, t, `UPDATE findings SET `+set+` WHERE tenant_id = $1 AND id = $2`, f.tenant.String(), id.String())
}

func TestCVEFigureMarks_SayWhatChanged_DB(t *testing.T) {
	ctx := context.Background()
	f := newMarkFixture(ctx, t, openGroupsDB(t))
	asset := f.asset.String()
	check := func(t *testing.T, want int) {
		t.Helper()
		got := f.marks(ctx, t)
		if want == 0 && len(got) == 0 {
			return
		}
		if len(got) != 1 || got[asset] != want {
			t.Fatalf("marks %v, want reasons %d on %s", got, want, asset)
		}
	}
	// In order: each write starts from what the one before left.
	for _, c := range []struct {
		set  string
		want int
	}{
		{"exploit_available = true", markCVE},
		{"cvss_score = 9.1", markCVE},
		{"cve_id = 'CVE-2026-0002'", markCVE},
		{`remediation = '{"fix_available": true}'`, markCVE},
		// A fix was already known: nothing that is counted changed.
		{`metadata = '{"fixed_versions": ["1.2"]}'`, 0},
		{"last_seen_at = now() + interval '1 hour'", markLastSeen},
		{"last_seen_at = now() + interval '2 hours', cvss_score = 5", markLastSeen | markCVE},
		{"created_at = created_at - interval '40 days'", markDashboard},
	} {
		t.Run(c.set, func(t *testing.T) {
			f.updateFinding(ctx, t, f.finding, c.set)
			check(t, c.want)
		})
	}
	t.Run("another organization is not marked", func(t *testing.T) {
		g := newMarkFixture(ctx, t, f.db)
		f.updateFinding(ctx, t, f.finding, "cvss_score = 2")
		check(t, markCVE)
		if got := g.marks(ctx, t); len(got) != 0 {
			t.Fatalf("other organization marked: %v", got)
		}
	})
	t.Run("a finding without a CVE seen again marks nothing", func(t *testing.T) {
		id := f.seedFinding(ctx, t, "")
		f.updateFinding(ctx, t, id, "last_seen_at = now() + interval '3 hours', cvss_score = 4")
		check(t, 0)
	})
	// It leaves the dates of the CVE as well as its counts.
	t.Run("a finding that loses its CVE", func(t *testing.T) {
		id := f.seedFinding(ctx, t, "CVE-2026-0003")
		f.updateFinding(ctx, t, id, "cve_id = NULL")
		check(t, markCVE|markLastSeen)
	})
}

func TestCVEFigureMarks_RemediationKeysAndTasks_DB(t *testing.T) {
	ctx := context.Background()
	f := newMarkFixture(ctx, t, openGroupsDB(t))
	tenant, finding, task := f.tenant.String(), f.finding.String(), shared.NewID().String()
	f.exec(ctx, t, `INSERT INTO remediation_actions (id, tenant_id, action_key, kind, title, origin)
		VALUES ($1, $2, 'manual:marks', 'manual', 't', 'manual')`, task, tenant)
	f.exec(ctx, t, `INSERT INTO remediation_tasks (id, tenant_id, action_id, title) VALUES ($1, $2, $1, 't')`, task, tenant)
	f.marks(ctx, t)
	check := func(step string, want bool) {
		t.Helper()
		got := f.marks(ctx, t)
		if (want && (len(got) != 1 || got[f.asset.String()] != markCVE)) || (!want && len(got) != 0) {
			t.Fatalf("%s: marks %v", step, got)
		}
	}

	f.exec(ctx, t, `INSERT INTO finding_remediation_keys (finding_id, tenant_id, remediation_key) VALUES ($1, $2, 'k1')`, finding, tenant)
	check("key added", true)
	f.exec(ctx, t, `UPDATE finding_remediation_keys SET title = 't', updated_at = now() WHERE tenant_id = $1 AND finding_id = $2`, tenant, finding)
	check("key rewritten", false)
	f.exec(ctx, t, `DELETE FROM finding_remediation_keys WHERE tenant_id = $1 AND finding_id = $2`, tenant, finding)
	check("key removed", true)

	f.exec(ctx, t, `INSERT INTO remediation_task_members (tenant_id, task_id, finding_id, join_source) VALUES ($1, $2, $3, 'manual')`,
		tenant, task, finding)
	check("member joins", true)
	f.exec(ctx, t, `UPDATE remediation_task_members SET left_at = now(), left_reason = 'removed' WHERE tenant_id = $1 AND finding_id = $2`, tenant, finding)
	check("member leaves", true)
	f.exec(ctx, t, `DELETE FROM remediation_task_members WHERE tenant_id = $1 AND finding_id = $2`, tenant, finding)
	check("member row removed", true)
}

// The dashboard refresh takes marks of the CVE figures off the queue and
// recomputes nothing for them; with a mark of its own beside them it does.
func TestCVEFigureMarks_RefreshIgnoresThem_DB(t *testing.T) {
	ctx := context.Background()
	f := newMarkFixture(ctx, t, openGroupsDB(t))
	for _, c := range []struct {
		reasons    []int
		recomputed int
	}{
		{[]int{markCVE}, 0},
		{[]int{markLastSeen}, 0},
		{[]int{markCVE | markLastSeen}, 0},
		{[]int{markDashboard | markCVE}, 1},
		{[]int{markCVE, markDashboard}, 1},
	} {
		for _, reasons := range c.reasons {
			f.exec(ctx, t, `INSERT INTO dash_dirty_assets (tenant_id, asset_id, reasons) VALUES ($1, $2, $3)`,
				f.tenant.String(), f.asset.String(), reasons)
		}
		var claimed, recomputed int
		if err := f.db.QueryRowContext(ctx, `SELECT claimed, recomputed FROM dash_process_dirty($1, 100)`,
			f.tenant.String()).Scan(&claimed, &recomputed); err != nil {
			t.Fatal(err)
		}
		if claimed != len(c.reasons) || recomputed != c.recomputed {
			t.Errorf("reasons %v: claimed %d, recomputed %d, want %d and %d",
				c.reasons, claimed, recomputed, len(c.reasons), c.recomputed)
		}
		if left := f.marks(ctx, t); len(left) != 0 {
			t.Errorf("reasons %v: still queued %v", c.reasons, left)
		}
	}
}

// The database's "a fix is known" is the one the list reads.
func TestCVEFigureInputs_FixKnownMatchesList_DB(t *testing.T) {
	ctx := context.Background()
	f := newMarkFixture(ctx, t, openGroupsDB(t))
	for _, set := range []string{
		`remediation = NULL, metadata = '{}'`,
		`remediation = '{"fix_available": true}'`,
		`remediation = '{"fix_available": false}', metadata = '{"fixed_versions": []}'`,
		`metadata = '{"fixed_versions": "1.2"}'`,
		`metadata = '{"fixed_versions": {"a": "1.2"}}'`,
		`metadata = '{"fixed_versions": 12}'`,
		`metadata = '{"fixed_versions": null}'`,
		`metadata = '{"fixed_versions": ["1.2"]}'`,
	} {
		f.updateFinding(ctx, t, f.finding, set)
		var view, list bool
		if err := f.db.QueryRowContext(ctx, `SELECT v.fix_known, `+vulnerability.FindingFixKnownSQL("findings")+`
			FROM findings JOIN cve_figure_inputs v ON v.id = findings.id
			WHERE findings.tenant_id = $1 AND findings.id = $2`, f.tenant.String(), f.finding.String()).Scan(&view, &list); err != nil {
			t.Fatal(err)
		}
		if view != list {
			t.Errorf("%s: view %v, list %v", set, view, list)
		}
	}
}

// inputWrites is one write per column the views read that changes only that
// column, with the reasons of which at least one must be marked. A column with
// no entry fails the test: add its write here, and its mark. "before" puts the
// finding in a state where the column can change; "$3" is the second asset or
// a pentest campaign, as the column needs.
var inputWrites = map[string]struct {
	set    string
	want   int
	before string
}{
	"findings.asset_id":             {set: "asset_id = $3", want: markDashboard | markCVE},
	"findings.status":               {set: "status = 'confirmed'", want: markDashboard},
	"findings.severity":             {set: "severity = 'low'", want: markDashboard},
	"findings.priority_class":       {set: "priority_class = 'P0'", want: markDashboard},
	"findings.sla_status":           {set: "sla_status = 'warning'", want: markDashboard},
	"findings.sla_deadline":         {set: "sla_deadline = now() + interval '9 days'", want: markDashboard},
	"findings.source":               {set: "source = 'dast'", want: markDashboard},
	"findings.is_in_kev":            {set: "is_in_kev = true", want: markDashboard},
	"findings.is_reachable":         {set: "is_reachable = true", want: markDashboard},
	"findings.first_detected_at":    {set: "first_detected_at = now() - interval '50 days'", want: markDashboard},
	"findings.created_at":           {set: "created_at = now() - interval '50 days'", want: markDashboard},
	"findings.resolved_at":          {set: "resolved_at = now() - interval '2 days'", want: markDashboard, before: "status = 'resolved'"},
	"findings.last_reopened_at":     {set: "last_reopened_at = now()", want: markDashboard},
	"findings.closure_reason":       {set: "closure_reason = 'fixed'", want: markDashboard, before: "status = 'resolved'"},
	"findings.pentest_campaign_id":  {set: "pentest_campaign_id = $3", want: markDashboard},
	"findings.branch_only":          {set: "branch_only = true", want: markDashboard},
	"findings.epss_score":           {set: "epss_score = 0.5", want: markDashboard},
	"findings.practice":             {set: "practice = 'compliance'", want: markDashboard},
	"findings.asset_out_of_scope":   {set: "asset_out_of_scope = true", want: markDashboard},
	"findings.verification_state":   {set: "verification_state = 'held'", want: markDashboard},
	"findings.cve_id":               {set: "cve_id = 'CVE-2026-0009'", want: markCVE},
	"findings.cvss_score":           {set: "cvss_score = 7.7", want: markCVE},
	"findings.exploit_available":    {set: "exploit_available = true", want: markCVE},
	"findings.last_seen_at":         {set: "last_seen_at = now() + interval '1 hour'", want: markLastSeen},
	"findings.remediation":          {set: `remediation = '{"fix_available": true}'`, want: markCVE},
	"findings.metadata":             {set: `metadata = '{"fixed_versions": ["2.0"]}'`, want: markCVE},
	"findings.fix_known":            {set: "fix_known = true", want: markCVE},
	"assets.is_internet_accessible": {set: "is_internet_accessible = true", want: markAsset},
	"assets.exposure":               {set: "exposure = 'public'", want: markAsset},
	"assets.is_crown_jewel":         {set: "is_crown_jewel = true", want: markAsset},
	"assets.program_only":           {set: "program_only = true", want: markAsset},
}

// Columns that identify or join rows: a write cannot change a figure through
// them alone. The rows of the two link tables (join, leave, insert, delete)
// are written by TestCVEFigureMarks_RemediationKeysAndTasks_DB.
var inputKeys = []string{
	"findings.id", "findings.tenant_id",
	"assets.id", "assets.tenant_id",
	"finding_remediation_keys.finding_id", "finding_remediation_keys.tenant_id",
	"remediation_task_members.finding_id", "remediation_task_members.tenant_id",
	"remediation_task_members.left_at", "remediation_task_members.role",
}

// viewColumns asks the database which table columns a view reads.
func viewColumns(ctx context.Context, t *testing.T, db *sql.DB, view string) []string {
	t.Helper()
	rows, err := db.QueryContext(ctx, `
		SELECT DISTINCT c.relname || '.' || a.attname
		FROM pg_rewrite r
		JOIN pg_depend d ON d.classid = 'pg_rewrite'::regclass AND d.objid = r.oid
			AND d.refclassid = 'pg_class'::regclass AND d.refobjsubid > 0
		JOIN pg_class c ON c.oid = d.refobjid
		JOIN pg_attribute a ON a.attrelid = d.refobjid AND a.attnum = d.refobjsubid
		WHERE r.ev_class = $1::regclass AND d.refobjid <> r.ev_class
		ORDER BY 1`, view)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("view %s reads no column: the check is broken", view)
	}
	return out
}

func TestCVEFigureMarks_EveryInputIsMarked_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	columns := append(viewColumns(ctx, t, db, "dash_figure_inputs"), viewColumns(ctx, t, db, "cve_figure_inputs")...)
	slices.Sort(columns)
	for _, column := range slices.Compact(columns) {
		if slices.Contains(inputKeys, column) {
			continue
		}
		t.Run(column, func(t *testing.T) {
			w, ok := inputWrites[column]
			if !ok {
				t.Fatalf("%s is an input of the figures and has no write here: add one, and a mark for it", column)
			}
			f := newMarkFixture(ctx, t, db)
			table, _, _ := strings.Cut(column, ".")
			id := f.finding
			if table == "assets" {
				id = f.asset
			}
			args := []any{f.tenant.String(), id.String()}
			switch column {
			case "findings.asset_id":
				args = append(args, f.other.String())
			case "findings.pentest_campaign_id":
				args = append(args, seedFactCampaign(ctx, t, db, f.tenant).String())
			}
			if w.before != "" {
				f.updateFinding(ctx, t, f.finding, w.before)
			}
			f.marks(ctx, t)
			f.exec(ctx, t, `UPDATE `+table+` SET `+w.set+` WHERE tenant_id = $1 AND id = $2`, args...)
			got := f.marks(ctx, t)
			if got[f.asset.String()]&w.want == 0 {
				t.Fatalf("a write of %s alone marked %v, want one of reasons %d", column, got, w.want)
			}
		})
	}
}

// The dashboard refresh reads findings directly, so its text is compared with
// the view: a column it starts to read must become an input first.
func TestCVEFigureMarks_DashboardReadsOnlyItsInputs_DB(t *testing.T) {
	ctx := context.Background()
	db := openGroupsDB(t)
	var source string
	if err := db.QueryRowContext(ctx, `SELECT prosrc FROM pg_proc WHERE proname = 'dash_recompute_asset'`).Scan(&source); err != nil {
		t.Fatal(err)
	}
	inputs := viewColumns(ctx, t, db, "dash_figure_inputs")
	// g also names finding_open_gaps there: this column is one of its own.
	notFindings := []string{"g.kind"}
	read := 0
	for _, m := range regexp.MustCompile(`\b[fg]\.([a-z_]+)`).FindAllStringSubmatch(source, -1) {
		if slices.Contains(notFindings, m[0]) {
			continue
		}
		var isFindingColumn bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = 'public' AND table_name = 'findings' AND column_name = $1)`, m[1]).Scan(&isFindingColumn); err != nil {
			t.Fatal(err)
		}
		if !isFindingColumn {
			continue
		}
		read++
		if !slices.Contains(inputs, "findings."+m[1]) {
			t.Errorf("dash_recompute_asset reads findings.%s, which is not in dash_figure_inputs", m[1])
		}
	}
	if read == 0 {
		t.Fatal("found no findings column in dash_recompute_asset: the check is broken")
	}
}
