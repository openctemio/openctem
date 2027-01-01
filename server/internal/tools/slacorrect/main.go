// Package slacorrect is the sla-correct command: after a named fault of the
// platform itself pulled SLA deadlines earlier, it puts each back to the date
// the finding's history recorded before the fault
// (docs/architecture/priority-explainability.md, "Deadlines a platform fault
// moved").
//
// It is not a way to move a deadline: the faults are a list in the code
// (bugs.go), the new date is only ever read from the history, never counted
// from today, and a finding is corrected only while its history proves the
// fault and nothing touched its deadline since. There is no API, MCP or web
// path to it.
//
// A dry run (the default) opens a read-only connection and prints counts per
// organization only. -apply needs -undo (a new file, mode 0600, written before
// each page) and -expect (the number of findings the dry run counted).
//
//	DATABASE_URL  postgres connection string; when unset it is built from the
//	              server's DB_HOST, DB_PORT, DB_USER, DB_PASSWORD, DB_NAME and
//	              DB_SSLMODE, so it runs as-is inside the API container
//
// Usage:
//
//	sla-correct -bug <name>                               dry run (changes nothing)
//	sla-correct -bug <name> -tenant <id>                  one organization
//	sla-correct -bug <name> -apply -undo <file> -expect N make the changes
//	sla-correct -bug <name> -revert <file> [-apply]       put an applied run back
//
// Exit status: 0 success, 1 the run failed, 2 usage or connection error.
package slacorrect

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"time"

	_ "github.com/lib/pq" // postgres driver

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Main runs the command with os.Args (see internal/server/tools.go for why it
// parses its flags on a fresh flag set).
func Main() {
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	bug := flag.String("bug", "", "the platform fault to correct (required): "+bugNames())
	tenantFlag := flag.String("tenant", "", "organization id (default: every organization)")
	apply := flag.Bool("apply", false, "make the changes (default: a dry run)")
	undo := flag.String("undo", "", "with -apply: the undo file to create, never overwritten")
	expect := flag.Int("expect", -1, "with -apply: the number of findings the dry run counted")
	revert := flag.String("revert", "", "undo file of an applied run: put its deadlines back")
	before := flag.String("before", "", "only history written before this time (RFC 3339; default: when the fix was released)")
	asJSON := flag.Bool("json", false, "print the report as JSON")
	timeout := flag.Duration("timeout", time.Hour, "overall time limit")
	flag.Parse()

	opts := Options{Bug: *bug, Apply: *apply, UndoPath: *undo, RevertPath: *revert, Expect: *expect}
	if *tenantFlag != "" {
		id, err := shared.IDFromString(*tenantFlag)
		if err != nil {
			fail(2, "-tenant: not an id")
		}
		opts.Tenant = &id
	}
	if *before != "" {
		t, err := time.Parse(time.RFC3339, *before)
		if err != nil {
			fail(2, "-before: not an RFC 3339 time")
		}
		opts.Before = t
	}
	if err := opts.validate(); err != nil {
		fail(2, err.Error())
	}
	dbURL := databaseURL()
	if dbURL == "" {
		fail(2, "DATABASE_URL (or DB_HOST/DB_*) must be set in the environment")
	}
	if !opts.Apply {
		dbURL = readOnlyURL(dbURL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		fail(2, "open database: "+err.Error())
	}
	defer func() { _ = db.Close() }()
	if err := db.PingContext(ctx); err != nil {
		fail(2, "connect: "+err.Error())
	}
	rep, err := Run(ctx, db, opts)
	if err != nil {
		// A run that stopped part way still says what it wrote.
		if rep != nil {
			fmt.Print(Render(rep))
		}
		fail(1, err.Error())
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Print(Render(rep))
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

// readOnlyURL makes every transaction of the connection read-only: the
// server refuses any write, so a dry run cannot change anything.
func readOnlyURL(dsn string) string {
	if u, err := url.Parse(dsn); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		q := u.Query()
		q.Set("default_transaction_read_only", "on")
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " default_transaction_read_only=on"
}

func fail(code int, msg string) {
	fmt.Fprintln(os.Stderr, "sla-correct: "+msg)
	os.Exit(code)
}
