// Package openworkrecountcmd is the open-work-recount command: it fills, for
// the stored days of the risk trend, the part of the open count that is not
// informational, from each organization's finding history. It writes only
// findings_open_work and work_recounted_at; the stored open counts never
// change. It never runs by itself.
//
//	DATABASE_URL  postgres connection string; when unset it is built from the
//	              server's DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME and
//	              DB_SSLMODE, so it runs as-is inside the API container
//
// Usage:
//
//	open-work-recount                          preview for every organization: days,
//	                                           mismatched days, days left blank (the
//	                                           connection is read-only)
//	open-work-recount -tenant <id>             one organization
//	open-work-recount -apply                   write; prints the run, needed to undo
//	open-work-recount -undo <run> [-apply]     empty the days that run wrote
//
// An applying run writes one audit entry per organization it changed
// (findings.open_work_recounted).
//
// Exit status: 0 success, 1 a run failed, 2 usage or connection error.
package openworkrecountcmd

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"net/url"
	"os"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/tools/toolaudit"
	"github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const name = "open-work-recount"

// Main runs the command with os.Args. It parses its flags on a fresh flag
// set: the server binary that dispatches to it (see internal/server/tools.go)
// registers its own flags on flag.CommandLine at init.
func Main() {
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	apply := flag.Bool("apply", false, "write (default is a preview)")
	tenantFlag := flag.String("tenant", "", "organization id (default: every organization with stored days to change)")
	undo := flag.String("undo", "", "empty the days written by this run (the time an applying run printed)")
	timeout := flag.Duration("timeout", 30*time.Minute, "overall time limit")
	flag.Parse()
	os.Exit(run(*apply, *tenantFlag, *undo, *timeout))
}

func run(apply bool, tenantFlag, undo string, timeout time.Duration) int {
	// Postgres keeps microseconds: the run is found again by this exact time.
	runAt := time.Now().UTC().Truncate(time.Microsecond)
	if undo != "" {
		t, err := time.Parse(time.RFC3339Nano, undo)
		if err != nil {
			return usage("-undo: not a run time")
		}
		runAt = t
	}
	var one shared.ID
	if tenantFlag != "" {
		id, err := shared.IDFromString(tenantFlag)
		if err != nil {
			return usage("-tenant: not an id")
		}
		one = id
	}
	dsn := databaseURL()
	if dsn == "" {
		return usage("DATABASE_URL (or DB_HOST/DB_*) must be set in the environment")
	}
	if !apply {
		// A preview only reads; the server enforces it.
		dsn = readOnlyURL(dsn)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		return usage("open database: " + err.Error())
	}
	defer func() { _ = db.Close() }()

	tenants := []shared.ID{one}
	if one.IsZero() {
		if tenants, err = tenantsToChange(ctx, db, undo != "", runAt); err != nil {
			return usage(err.Error())
		}
	}
	mode := "preview"
	if apply {
		mode = "applied"
	}
	var auditWriter toolaudit.Writer = postgres.NewAuditRepository(&postgres.DB{DB: db})
	runID := runAt.Format(time.RFC3339Nano)
	code := 0
	for _, t := range tenants {
		changed, counts, err := runTenant(ctx, db, t, runAt, apply, undo != "", mode)
		if err == nil && apply && changed > 0 {
			err = toolaudit.Record(ctx, auditWriter, toolaudit.Event{
				TenantID: t, Action: audit.ActionFindingsOpenWorkRecounted, ResourceType: audit.ResourceTypeFinding,
				Actor: name, RunID: runID, Counts: counts,
			})
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: organization %s: %v\n", name, t, err)
			code = 1
		}
	}
	if apply && undo == "" {
		fmt.Printf("run %s (to undo: %s -undo %s -apply)\n", runID, name, runID)
	}
	return code
}

// runTenant runs the recount or the undo for one organization, prints what it did
// and returns the number of days changed with the counts of the audit entry.
func runTenant(ctx context.Context, db *sql.DB, t shared.ID, runAt time.Time, apply, undo bool, mode string) (int, map[string]int, error) {
	if undo {
		n, err := Undo(ctx, db, t, runAt, apply)
		if err != nil {
			return 0, nil, err
		}
		fmt.Printf("organization %s (%s): %d days emptied\n", t, mode, n)
		return n, map[string]int{"days_emptied": n}, nil
	}
	rep, err := Recount(ctx, db, t, apply, runAt)
	if err != nil {
		return 0, nil, err
	}
	fmt.Printf("organization %s (%s): %d days, %d filled, %d mismatched, %d left blank, %d counted under an older rule\n",
		t, mode, rep.Days, rep.Filled, rep.Mismatched, rep.Blank, rep.OlderRule)
	return rep.Filled, map[string]int{"days_filled": rep.Filled}, nil
}

func tenantsToChange(ctx context.Context, db *sql.DB, undo bool, runAt time.Time) ([]shared.ID, error) {
	q, args := `SELECT DISTINCT tenant_id FROM risk_snapshots
		WHERE findings_open_work IS NULL AND snapshot_date < (now() AT TIME ZONE 'UTC')::date ORDER BY 1`, []any{}
	if undo {
		q, args = `SELECT DISTINCT tenant_id FROM risk_snapshots WHERE work_recounted_at = $1 ORDER BY 1`, []any{runAt}
	}
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list organizations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []shared.ID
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
	return out, rows.Err()
}

func usage(msg string) int {
	fmt.Fprintln(os.Stderr, name+": "+msg)
	return 2
}

func databaseURL() string {
	if v := os.Getenv("DATABASE_URL"); v != "" {
		return v
	}
	host := os.Getenv("DB_HOST")
	if host == "" {
		return ""
	}
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword(get("DB_USER", "openctem"), os.Getenv("DB_PASSWORD")),
		Host:     host + ":" + get("DB_PORT", "5432"),
		Path:     "/" + get("DB_NAME", "openctem"),
		RawQuery: "sslmode=" + url.QueryEscape(get("DB_SSLMODE", "disable")),
	}
	return u.String()
}

// readOnlyURL makes every transaction of the connection read-only, for a URL
// or a key=value DSN.
func readOnlyURL(dsn string) string {
	if u, err := url.Parse(dsn); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		q := u.Query()
		q.Set("default_transaction_read_only", "on")
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " default_transaction_read_only=on"
}
