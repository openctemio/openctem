package postgres

import (
	"context"
	"database/sql"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// The role scripts send passwords in ALTER ROLE commands, which
// pg_stat_statements stores as written (it replaces constants in queries, not
// in utility commands) and which the server log repeats when they fail. Each
// script turns both off for its own session. These tests run a script on a
// database set up to record everything, then look for a marker password.

const monitorScript = "../../../deploy/observability/postgres/monitor-role.sql"

// quietCheck is appended to a script's session: what it left in force.
const quietCheck = `SELECT 'session:' || current_setting('log_statement') || ',' ||
	current_setting('log_min_duration_statement') || ',' ||
	current_setting('log_min_error_statement') || ',' ||
	coalesce(current_setting('pg_stat_statements.track_utility', true), 'unset')`

const quietWant = "session:none,-1,panic,off"

func TestRoleScriptKeepsPasswordsOut(t *testing.T) {
	for _, failing := range []bool{false, true} {
		name := "command succeeds"
		if failing {
			name = "command fails"
		}
		t.Run(name, func(t *testing.T) {
			q := newQuietDB(t)
			sfx := randHex(t)
			appRole, migRole, admRole := "lpq_app_"+sfx, "lpq_mig_"+sfx, "lpq_adm_"+sfx
			t.Cleanup(func() { q.dropRoles(appRole, migRole, admRole) })
			marker := "marker" + randHex(t) + randHex(t)
			pass := func(role string) string {
				if failing {
					return marker + role // passwordcheck refuses the user name
				}
				return marker
			}
			if failing {
				q.refusePasswordsWithUserName(t)
			}
			out, err := q.run(script, "app_user="+appRole, "migrator_user="+migRole, "admin_user="+admRole,
				"app_password="+pass(appRole), "migrator_password="+pass(migRole), "admin_password="+pass(admRole))
			q.check(t, marker, strings.ReplaceAll(out, marker, "[marker]"), err, failing)
		})
	}
}

func TestMonitorRoleScriptKeepsPasswordsOut(t *testing.T) {
	const role = "openctem_monitor"
	for _, failing := range []bool{false, true} {
		name := "command succeeds"
		if failing {
			name = "command fails"
		}
		t.Run(name, func(t *testing.T) {
			q := newQuietDB(t)
			var exists bool
			if err := q.root.QueryRowContext(q.ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, role).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if exists {
				t.Skip("the monitoring role already exists on this server: not changing its password")
			}
			t.Cleanup(func() { q.dropRoles(role) })
			marker := "marker" + randHex(t) + randHex(t)
			pw := marker
			if failing {
				pw += role
				q.refusePasswordsWithUserName(t)
			}
			out, err := q.run(monitorScript, "pw="+pw)
			q.check(t, marker, strings.ReplaceAll(out, marker, "[marker]"), err, failing)
		})
	}
}

type quietDB struct {
	ctx        context.Context
	root       *sql.DB
	psql       string
	dsn, name  string
	statements bool // pg_stat_statements is loaded
}

// newQuietDB creates a scratch database that logs every statement and, when
// pg_stat_statements is loaded, records utility commands.
func newQuietDB(t *testing.T) *quietDB {
	t.Helper()
	admin := testdb.AdminURL()
	if admin == "" {
		t.Skip("DATABASE_URL not set to a test database")
	}
	psql, err := exec.LookPath("psql")
	if err != nil {
		t.Skip("psql not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	root := open(t, admin)
	var super bool
	var preload string
	if err := root.QueryRowContext(ctx, `SELECT rolsuper, current_setting('shared_preload_libraries')
		FROM pg_roles WHERE rolname = current_user`).Scan(&super, &preload); err != nil {
		t.Fatal(err)
	}
	if !super {
		t.Skip("needs a superuser connection")
	}
	q := &quietDB{ctx: ctx, root: root, psql: psql, name: "lpq_" + randHex(t) + "_test",
		statements: strings.Contains(preload, "pg_stat_statements")}
	exec1(ctx, t, root, `CREATE DATABASE `+q.name)
	t.Cleanup(func() {
		_, _ = root.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+q.name+` WITH (FORCE)`)
	})
	q.dsn = withDB(t, admin, q.name)
	exec1(ctx, t, root, `ALTER DATABASE `+q.name+` SET log_statement = 'all'`)
	exec1(ctx, t, root, `ALTER DATABASE `+q.name+` SET log_min_duration_statement = 0`)
	exec1(ctx, t, root, `ALTER DATABASE `+q.name+` SET log_min_error_statement = 'error'`)
	if q.statements {
		exec1(ctx, t, root, `ALTER DATABASE `+q.name+` SET pg_stat_statements.track_utility = on`)
		db := open(t, q.dsn)
		exec1(ctx, t, db, `CREATE EXTENSION IF NOT EXISTS pg_stat_statements`)
		_ = db.Close()
	}
	return q
}

// run runs a role script and, in the same session, reports its settings.
func (q *quietDB) run(file string, vars ...string) (string, error) {
	args := []string{q.dsn, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"}
	for _, v := range vars {
		args = append(args, "-v", v)
	}
	args = append(args, "-f", file, "-c", quietCheck)
	out, err := exec.CommandContext(q.ctx, q.psql, args...).CombinedOutput()
	return string(out), err
}

// refusePasswordsWithUserName makes an ALTER ROLE ... PASSWORD fail in the
// scratch database, with the server's own password check module.
func (q *quietDB) refusePasswordsWithUserName(t *testing.T) {
	t.Helper()
	conn, err := q.root.Conn(q.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.ExecContext(q.ctx, `LOAD 'passwordcheck'`); err != nil {
		t.Skipf("passwordcheck module not installed: %v", err)
	}
	exec1(q.ctx, t, q.root, `ALTER DATABASE `+q.name+` SET session_preload_libraries = 'passwordcheck'`)
}

func (q *quietDB) dropRoles(roles ...string) {
	c := context.Background()
	db, err := sql.Open("postgres", q.dsn)
	if err == nil {
		for _, r := range roles {
			// Privileges held in the scratch database go first.
			_, _ = db.ExecContext(c, `DROP OWNED BY `+r)
		}
		_ = db.Close()
	}
	// Dropping a role needs the superuser: the merge queue runs the tests as
	// the least-privilege app role.
	root, err := sql.Open("postgres", testdb.AdminURL())
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	for _, r := range roles {
		_, _ = root.ExecContext(c, `DROP ROLE IF EXISTS `+r)
	}
}

// check looks for the marker in pg_stat_statements and in the server log. The
// marker never goes into a statement of the test itself: both are read whole
// and searched here.
func (q *quietDB) check(t *testing.T, marker, out string, err error, failing bool) {
	t.Helper()
	switch {
	case failing && (err == nil || !strings.Contains(out, "password must not contain user name")):
		t.Fatalf("the password command did not fail: %v\n%s", err, out)
	case !failing && err != nil:
		t.Fatalf("the script failed: %v\n%s", err, out)
	case !failing && !strings.Contains(out, quietWant):
		t.Errorf("the script's session does not report %q:\n%s", quietWant, out)
	}
	if q.statements {
		db := open(t, q.dsn)
		rows, err := db.QueryContext(q.ctx, `SELECT query FROM pg_stat_statements`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		found := 0
		for rows.Next() {
			var query string
			if err := rows.Scan(&query); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(query, marker) {
				found++
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if found > 0 {
			t.Errorf("pg_stat_statements holds the password in %d statements", found)
		}
	} else {
		t.Log("pg_stat_statements is not loaded on this server: not checked")
	}
	q.checkLog(t, marker)
}

// checkLog reads the server's log file; only a server with the logging
// collector has one that SQL can read.
func (q *quietDB) checkLog(t *testing.T, marker string) {
	t.Helper()
	var collector string
	if err := q.root.QueryRowContext(q.ctx, `SELECT current_setting('logging_collector')`).Scan(&collector); err != nil {
		t.Fatal(err)
	}
	if collector != "on" {
		t.Log("the server has no log file (logging_collector off): log not checked")
		return
	}
	// A line of our own, to know the log has caught up with the script.
	end := "end" + randHex(t)
	_, _ = q.root.ExecContext(q.ctx, `SELECT '`+end+`'::int`)
	var log string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if err := q.root.QueryRowContext(q.ctx, `SELECT pg_read_file(pg_current_logfile())`).Scan(&log); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(log, end) {
			break
		}
	}
	if !strings.Contains(log, end) {
		t.Fatal("the server log never showed the test's own line")
	}
	if n := strings.Count(log, marker); n > 0 {
		t.Errorf("the server log holds the password %d times", n)
	}
}
