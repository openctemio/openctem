// Package postgres holds the least-privilege database bootstrap
// (least-privilege-roles.sql, owner decision D-6) and its test. See
// docs/deployment/database-roles.md.
package postgres

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/migrate"
	"github.com/openctemio/openctem/server/internal/testdb"
)

const script = "least-privilege-roles.sql"

// TestLeastPrivilegeRoles bootstraps a scratch database with the script and
// proves the app role can do the API's work and nothing more. It needs a
// superuser DATABASE_URL (the Postgres CI tier) and psql; it skips otherwise.
func TestLeastPrivilegeRoles(t *testing.T) {
	admin := testdb.AdminURL() // creates a database and roles: needs a superuser
	if admin == "" {
		t.Skip("DATABASE_URL not set to a test database")
	}
	psql, err := exec.LookPath("psql")
	if err != nil {
		t.Skip("psql not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	root := open(t, admin)
	var super bool
	if err := root.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super); err != nil {
		t.Fatal(err)
	}
	if !super {
		t.Skip("needs a superuser connection; the least-privilege CI job runs the suite as the app role")
	}

	sfx := randHex(t)
	dbName, appRole, migRole, admRole := "lp_"+sfx+"_test", "lp_app_"+sfx, "lp_mig_"+sfx, "lp_adm_"+sfx
	appPass, migPass, admPass := randHex(t), randHex(t)+"'quote", randHex(t)
	exec1(ctx, t, root, `CREATE DATABASE `+dbName)
	t.Cleanup(func() {
		c := context.Background()
		_, _ = root.ExecContext(c, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1`, dbName)
		_, _ = root.ExecContext(c, `DROP DATABASE IF EXISTS `+dbName)
		for _, r := range []string{appRole, migRole, admRole} {
			_, _ = root.ExecContext(c, `DROP ROLE IF EXISTS `+r)
		}
		_ = root.Close()
	})
	scratchAdmin := withDB(t, admin, dbName)

	run := func(vars ...string) (string, error) {
		args := []string{scratchAdmin, "-X", "-q", "-v", "ON_ERROR_STOP=1", "-f", script}
		for _, v := range vars {
			args = append(args, "-v", v)
		}
		out, err := exec.CommandContext(ctx, psql, args...).CombinedOutput()
		return string(out), err
	}
	bootstrap := func() {
		t.Helper()
		out, err := run("app_user="+appRole, "migrator_user="+migRole,
			"app_password="+appPass, "migrator_password="+migPass)
		if err != nil {
			t.Fatalf("bootstrap failed: %v\n%s", err, out)
		}
		if !strings.Contains(out, "least-privilege roles: OK") {
			t.Fatalf("bootstrap did not verify:\n%s", out)
		}
	}

	// A fresh database: bootstrap, then a "migration" as the migrator.
	bootstrap()
	mig := open(t, withUser(t, scratchAdmin, migRole, migPass))
	exec1(ctx, t, mig, `CREATE TABLE tenants (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text)`)
	exec1(ctx, t, mig, `CREATE TABLE findings (id bigserial PRIMARY KEY, tenant_id uuid REFERENCES tenants(id))`)
	exec1(ctx, t, mig, `CREATE INDEX CONCURRENTLY findings_tenant ON findings(tenant_id)`)
	exec1(ctx, t, mig, `CREATE TABLE epss_scores (cve_id text PRIMARY KEY)`)
	exec1(ctx, t, mig, `INSERT INTO schema_migrations VALUES (1, false)`)
	exec1(ctx, t, mig, `INSERT INTO schema_migrations_applied (version, name) VALUES (1, 'first')`)
	exec1(ctx, t, mig, `CREATE TABLE admin_audit_logs (id bigserial PRIMARY KEY, action text)`)
	exec1(ctx, t, mig, `CREATE TABLE admin_audit_chain_anchors (id bigserial PRIMARY KEY)`)
	// An extension's schema, migrated before this run of the script: its own
	// tracking tables (same names as the core's) and an application table.
	for _, q := range []string{
		`CREATE SCHEMA ext_acme`,
		`CREATE TABLE ext_acme.schema_migrations (version bigint NOT NULL PRIMARY KEY, dirty boolean NOT NULL)`,
		`CREATE TABLE ext_acme.schema_migrations_applied (version bigint NOT NULL PRIMARY KEY, name text NOT NULL)`,
		`INSERT INTO ext_acme.schema_migrations VALUES (1, false)`,
		`INSERT INTO ext_acme.schema_migrations_applied VALUES (1, 'first')`,
		`CREATE TABLE ext_acme.widgets (id bigserial PRIMARY KEY, name text)`,
	} {
		exec1(ctx, t, mig, q)
	}
	// Idempotent, and it grants the special cases (TRUNCATE on the feeds).
	bootstrap()

	app := open(t, withUser(t, scratchAdmin, appRole, appPass))

	// Attributes and memberships.
	var su, cdb, crole, repl, bypass bool
	if err := app.QueryRowContext(ctx, `SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
		FROM pg_roles WHERE rolname = current_user`).Scan(&su, &cdb, &crole, &repl, &bypass); err != nil {
		t.Fatal(err)
	}
	if su || cdb || crole || repl || bypass {
		t.Fatalf("app role has a privileged attribute: super=%v createdb=%v createrole=%v replication=%v bypassrls=%v", su, cdb, crole, repl, bypass)
	}
	var memberships int
	if err := app.QueryRowContext(ctx, `SELECT count(*) FROM pg_auth_members WHERE member = (SELECT oid FROM pg_roles WHERE rolname = current_user)`).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if memberships != 0 {
		t.Fatalf("app role is a member of %d roles, want 0", memberships)
	}

	// What the API does at run time works.
	var tenant string
	if err := app.QueryRowContext(ctx, `INSERT INTO tenants (name) VALUES ('a') RETURNING id`).Scan(&tenant); err != nil {
		t.Fatalf("insert (default privileges on a migrator table): %v", err)
	}
	exec1(ctx, t, app, `INSERT INTO findings (tenant_id) VALUES ($1)`, tenant)
	exec1(ctx, t, app, `UPDATE findings SET tenant_id = tenant_id WHERE tenant_id = $1`, tenant)
	exec1(ctx, t, app, `DELETE FROM findings WHERE tenant_id = $1`, tenant)
	exec1(ctx, t, app, `SELECT pg_advisory_xact_lock(42)`)
	exec1(ctx, t, app, `SELECT set_config('app.current_tenant_id', $1, false)`, tenant)
	exec1(ctx, t, app, `TRUNCATE epss_scores`)
	// The administrators' audit log: append and read only.
	exec1(ctx, t, app, `INSERT INTO admin_audit_logs (action) VALUES ('test')`)
	exec1(ctx, t, app, `SELECT count(*) FROM admin_audit_logs`)
	var version int
	if err := app.QueryRowContext(ctx, `SELECT version FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatalf("read schema_migrations: %v", err)
	}
	exec1(ctx, t, app, `SELECT count(*) FROM schema_migrations_applied`)
	tx, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE staging (x int) ON COMMIT DROP`); err != nil {
		t.Fatalf("temp table (EPSS import): %v", err)
	}
	_ = tx.Rollback()

	// An extension's schema: its tables are the app's, its tracking tables
	// are read only.
	exec1(ctx, t, app, `INSERT INTO ext_acme.widgets (name) VALUES ('w')`)
	exec1(ctx, t, app, `UPDATE ext_acme.widgets SET name = 'v'`)
	exec1(ctx, t, app, `DELETE FROM ext_acme.widgets`)
	exec1(ctx, t, app, `SELECT count(*) FROM ext_acme.schema_migrations`)
	exec1(ctx, t, app, `SELECT count(*) FROM ext_acme.schema_migrations_applied`)
	for _, q := range []string{
		`INSERT INTO ext_acme.schema_migrations VALUES (2, false)`,
		`UPDATE ext_acme.schema_migrations SET dirty = true`,
		`DELETE FROM ext_acme.schema_migrations`,
		`TRUNCATE ext_acme.schema_migrations`,
		`INSERT INTO ext_acme.schema_migrations_applied VALUES (2, 'forged')`,
		`UPDATE ext_acme.schema_migrations_applied SET name = 'forged'`,
		`DELETE FROM ext_acme.schema_migrations_applied`,
		`TRUNCATE ext_acme.schema_migrations_applied`,
	} {
		if _, err := app.ExecContext(ctx, q); err == nil {
			t.Errorf("app role was allowed: %s", q)
		}
	}
	extensionMigratedLater(ctx, t, withUser(t, scratchAdmin, migRole, migPass), mig, appRole)

	// And nothing more.
	for _, q := range []string{
		`CREATE TABLE evil (x int)`,
		`ALTER TABLE findings ADD COLUMN x int`,
		`DROP TABLE findings`,
		`CREATE INDEX evil_idx ON findings(id)`,
		`TRUNCATE findings`,
		`UPDATE schema_migrations SET dirty = true`,
		`DELETE FROM schema_migrations`,
		`INSERT INTO schema_migrations_applied (version, name) VALUES (2, 'forged')`,
		`UPDATE schema_migrations_applied SET name = 'forged'`,
		`DELETE FROM schema_migrations_applied`,
		`UPDATE admin_audit_logs SET action = 'forged'`,
		`DELETE FROM admin_audit_logs`,
		`TRUNCATE admin_audit_logs`,
		`INSERT INTO admin_audit_chain_anchors DEFAULT VALUES`,
		`UPDATE audit_logs SET action = 'forged'`,
		`TRUNCATE audit_logs CASCADE`,
		`UPDATE audit_chain_anchors SET anchor_hash = anchor_hash`,
		`DELETE FROM admin_audit_chain_anchors`,
		`COPY findings TO '/tmp/openctem-lp-test'`,
		`COPY findings FROM PROGRAM 'id'`,
		`SELECT pg_read_file('/etc/passwd')`,
		`CREATE ROLE evil`,
		`CREATE SCHEMA evil`,
		`ALTER ROLE ` + appRole + ` SUPERUSER`,
		`SET ROLE ` + migRole,
		`CREATE EXTENSION IF NOT EXISTS dblink`,
	} {
		if _, err := app.ExecContext(ctx, q); err == nil {
			t.Errorf("app role was allowed: %s", q)
		}
	}

	// The console's identity tables with their own role: the app role keeps
	// reading admin_users and nothing else of them.
	for _, q := range []string{
		`CREATE TABLE admin_users (id bigserial PRIMARY KEY, user_id uuid)`,
		`CREATE TABLE admin_credentials (admin_id bigint PRIMARY KEY)`,
		`CREATE TABLE admin_sessions (id bigserial PRIMARY KEY)`,
		`CREATE TABLE platform_identity_provider (id int PRIMARY KEY)`,
		`CREATE TABLE admin_idp_login_states (state_hash text PRIMARY KEY)`,
		`CREATE TABLE admin_approvals (id bigserial PRIMARY KEY)`,
		`CREATE TABLE platform_roles (id bigserial PRIMARY KEY)`,
		`CREATE TABLE platform_role_permissions (role_id bigint)`,
		`CREATE TABLE platform_role_assignments (admin_id bigint)`,
		`CREATE TABLE admin_webauthn_credentials (id bigserial PRIMARY KEY, name text)`,
		`CREATE TABLE admin_recovery_codes (id bigserial PRIMARY KEY, used_at timestamptz)`,
		`CREATE TABLE admin_webauthn_ceremonies (id bigserial PRIMARY KEY)`,
		`CREATE TABLE admin_promotions (id bigserial PRIMARY KEY, status text, decided_at timestamptz, admin_id bigint, linked_at timestamptz)`,
		`CREATE TABLE users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text)`,
		`CREATE TABLE tenant_members (user_id uuid)`,
	} {
		exec1(ctx, t, mig, q)
	}
	adminVars := []string{"app_user=" + appRole, "migrator_user=" + migRole, "app_password=" + appPass,
		"migrator_password=" + migPass, "admin_user=" + admRole, "admin_password=" + admPass}
	if out, err := run(adminVars...); err != nil || !strings.Contains(out, "writes the console identity tables") {
		t.Fatalf("bootstrap with admin_user: %v\n%s", err, out)
	}
	if out, err := run(adminVars...); err != nil { // idempotent
		t.Fatalf("second bootstrap with admin_user: %v\n%s", err, out)
	}
	exec1(ctx, t, app, `SELECT count(*) FROM admin_users`)
	for _, q := range []string{
		`INSERT INTO admin_users (user_id) VALUES (NULL)`,
		`UPDATE admin_users SET user_id = NULL`,
		`DELETE FROM admin_users`,
		`INSERT INTO admin_sessions DEFAULT VALUES`,
		`SELECT count(*) FROM admin_sessions`,
		`SELECT count(*) FROM admin_credentials`,
		`DELETE FROM admin_credentials`,
		`SELECT count(*) FROM platform_identity_provider`,
		`INSERT INTO admin_idp_login_states VALUES ('x')`,
		`INSERT INTO admin_approvals DEFAULT VALUES`,
		`SELECT count(*) FROM admin_approvals`,
		`SELECT count(*) FROM platform_roles`,
		`SELECT count(*) FROM platform_role_permissions`,
		`SELECT count(*) FROM platform_role_assignments`,
		`INSERT INTO platform_role_assignments VALUES (1)`,
		// The console's second factors: a planted passkey or recovery code
		// is an administrator takeover.
		`INSERT INTO admin_webauthn_credentials (name) VALUES ('planted')`,
		`UPDATE admin_webauthn_credentials SET name = name`,
		`DELETE FROM admin_webauthn_credentials`,
		`SELECT count(*) FROM admin_webauthn_credentials`,
		`INSERT INTO admin_recovery_codes DEFAULT VALUES`,
		`UPDATE admin_recovery_codes SET used_at = NULL`,
		`SELECT count(*) FROM admin_recovery_codes`,
		`INSERT INTO admin_webauthn_ceremonies DEFAULT VALUES`,
		`SELECT count(*) FROM admin_webauthn_ceremonies`,
		// Promotions: the app records the account's answer only; it never
		// creates one or links an administrator.
		`INSERT INTO admin_promotions DEFAULT VALUES`,
		`UPDATE admin_promotions SET admin_id = 1`,
		`UPDATE admin_promotions SET linked_at = now()`,
		`DELETE FROM admin_promotions`,
	} {
		if _, err := app.ExecContext(ctx, q); err == nil {
			t.Errorf("app role was allowed on the console's tables: %s", q)
		}
	}
	exec1(ctx, t, app, `SELECT count(*) FROM admin_promotions`)
	exec1(ctx, t, app, `UPDATE admin_promotions SET status = 'accepted', decided_at = now()`)
	rerunIsAtomic(ctx, t, scratchAdmin, app, func() (string, error) { return run(adminVars...) })
	adm := open(t, withUser(t, scratchAdmin, admRole, admPass))
	exec1(ctx, t, adm, `INSERT INTO admin_users (user_id) VALUES (NULL)`)
	exec1(ctx, t, adm, `INSERT INTO admin_sessions DEFAULT VALUES`)
	exec1(ctx, t, adm, `INSERT INTO admin_credentials VALUES (1)`)
	exec1(ctx, t, adm, `INSERT INTO platform_identity_provider VALUES (1)`)
	exec1(ctx, t, adm, `INSERT INTO admin_idp_login_states VALUES ('x')`)
	exec1(ctx, t, adm, `INSERT INTO admin_approvals DEFAULT VALUES`)
	exec1(ctx, t, adm, `INSERT INTO platform_roles DEFAULT VALUES`)
	exec1(ctx, t, adm, `INSERT INTO platform_role_assignments VALUES (1)`)
	exec1(ctx, t, adm, `SELECT count(*) FROM platform_role_permissions`)
	exec1(ctx, t, adm, `INSERT INTO admin_webauthn_credentials (name) VALUES ('key')`)
	exec1(ctx, t, adm, `UPDATE admin_webauthn_credentials SET name = 'renamed'`)
	exec1(ctx, t, adm, `INSERT INTO admin_recovery_codes DEFAULT VALUES`)
	exec1(ctx, t, adm, `UPDATE admin_recovery_codes SET used_at = now()`)
	exec1(ctx, t, adm, `INSERT INTO admin_webauthn_ceremonies DEFAULT VALUES`)
	exec1(ctx, t, adm, `DELETE FROM admin_webauthn_ceremonies`)
	exec1(ctx, t, adm, `DELETE FROM admin_webauthn_credentials`)
	exec1(ctx, t, adm, `INSERT INTO admin_promotions (status) VALUES ('pending')`)
	exec1(ctx, t, adm, `UPDATE admin_promotions SET linked_at = now(), admin_id = 1`)
	exec1(ctx, t, adm, `INSERT INTO admin_audit_logs (action) VALUES ('console')`)
	exec1(ctx, t, adm, `SELECT count(*) FROM admin_audit_logs`)
	exec1(ctx, t, adm, `SELECT count(*) FROM admin_audit_chain_anchors`)
	exec1(ctx, t, adm, `SELECT count(*) FROM users`)
	exec1(ctx, t, adm, `UPDATE users SET name = name`)
	exec1(ctx, t, adm, `SELECT count(*) FROM tenant_members`)
	exec1(ctx, t, adm, `DELETE FROM admin_sessions`)
	// The console role reaches nothing else: no tenant data, no write beyond
	// its tables, the users and memberships it only links against.
	for _, q := range []string{
		`SELECT count(*) FROM tenants`,
		`SELECT count(*) FROM findings`,
		`UPDATE findings SET tenant_id = tenant_id`,
		`INSERT INTO findings (tenant_id) VALUES (NULL)`,
		`SELECT count(*) FROM schema_migrations`,
		`SELECT count(*) FROM schema_migrations_applied`,
		`INSERT INTO users (name) VALUES ('x')`,
		`DELETE FROM users`,
		`INSERT INTO tenant_members (user_id) VALUES (NULL)`,
		`UPDATE tenant_members SET user_id = user_id`,
		`DELETE FROM tenant_members`,
		`INSERT INTO admin_audit_chain_anchors DEFAULT VALUES`,
		`TRUNCATE admin_sessions`,
	} {
		if _, err := adm.ExecContext(ctx, q); err == nil {
			t.Errorf("console role was allowed outside its tables: %s", q)
		}
	}
	for _, q := range []string{
		`UPDATE admin_audit_logs SET action = 'forged'`,
		`DELETE FROM admin_audit_logs`,
		`CREATE TABLE evil (x int)`,
		`UPDATE schema_migrations SET dirty = true`,
		`SET ROLE ` + appRole,
	} {
		if _, err := adm.ExecContext(ctx, q); err == nil {
			t.Errorf("console role was allowed: %s", q)
		}
	}
	// Without admin_user (a rollback to a release before the console role)
	// the script gives the app its write back.
	if out, err := run("app_user="+appRole, "migrator_user="+migRole); err != nil {
		t.Fatalf("bootstrap without admin_user: %v\n%s", err, out)
	}
	exec1(ctx, t, app, `INSERT INTO admin_users (user_id) VALUES (NULL)`)
	exec1(ctx, t, app, `DELETE FROM admin_sessions`)
	if out, err := run("app_user="+appRole, "migrator_user="+migRole, "admin_user="+appRole); err == nil {
		t.Errorf("bootstrap accepted the app role as admin_user:\n%s", out)
	}

	// PUBLIC can no longer connect to the database.
	var publicConnect bool
	if err := root.QueryRowContext(ctx, `SELECT has_database_privilege('public', $1, 'CONNECT')`, dbName).Scan(&publicConnect); err != nil {
		t.Fatal(err)
	}
	if publicConnect {
		t.Error("PUBLIC still has CONNECT on the database")
	}

	// Role-level limits: defaults, and an override that really cancels a statement.
	var stmt, idle string
	fresh := open(t, withUser(t, scratchAdmin, appRole, appPass))
	if err := fresh.QueryRowContext(ctx, `SELECT current_setting('statement_timeout'), current_setting('idle_in_transaction_session_timeout')`).Scan(&stmt, &idle); err != nil {
		t.Fatal(err)
	}
	if stmt != "1min" || idle != "1min" {
		t.Errorf("app role limits = statement_timeout %q, idle_in_transaction_session_timeout %q; want 1min and 1min", stmt, idle)
	}
	_ = fresh.Close()
	if out, err := run("app_user="+appRole, "migrator_user="+migRole, "app_statement_timeout=1s"); err != nil {
		t.Fatalf("bootstrap with a statement timeout: %v\n%s", err, out)
	}
	short := open(t, withUser(t, scratchAdmin, appRole, appPass))
	if _, err := short.ExecContext(ctx, `SELECT pg_sleep(3)`); err == nil || !strings.Contains(err.Error(), "statement timeout") {
		t.Errorf("a 3 s statement under a 1 s app limit: err = %v, want a statement timeout", err)
	}
	_ = short.Close()
	var migStmt string
	mig2 := open(t, withUser(t, scratchAdmin, migRole, migPass))
	if err := mig2.QueryRowContext(ctx, `SELECT current_setting('statement_timeout')`).Scan(&migStmt); err != nil {
		t.Fatal(err)
	}
	if migStmt != "0" {
		t.Errorf("migrator statement_timeout = %q, want none", migStmt)
	}
	_ = mig2.Close()

	// The script refuses to make the superuser running it the app role.
	var self string
	if err := root.QueryRowContext(ctx, `SELECT current_user`).Scan(&self); err != nil {
		t.Fatal(err)
	}
	if out, err := run("app_user="+self, "migrator_user="+migRole); err == nil {
		t.Errorf("bootstrap accepted the superuser as app_user:\n%s", out)
	}
}

func open(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(2)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func exec1(ctx context.Context, t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func randHex(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func withDB(t *testing.T, dsn, db string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme == "" {
		t.Skip("DATABASE_URL is not a postgres:// URL")
	}
	u.Path = "/" + db
	return u.String()
}

func withUser(t *testing.T, dsn, user, pass string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, pass)
	return u.String()
}

// extensionMigratedLater: an extension's first migration runs (as the
// migrator, in the extension's schema) after the roles script. The
// migrator's default privileges hand the app DML on every table it creates,
// the runner's tracking tables included; the runner must take every write on
// those back in the same run, and leave the extension's own table alone.
func extensionMigratedLater(ctx context.Context, t *testing.T, migratorURL string, mig *sql.DB, appRole string) {
	t.Helper()
	exec1(ctx, t, mig, `CREATE SCHEMA ext_late`)
	dir := t.TempDir()
	for name, body := range map[string]string{
		"20990101000000_widgets.up.sql":   `CREATE TABLE gadgets (id bigserial PRIMARY KEY, name text);`,
		"20990101000000_widgets.down.sql": `DROP TABLE gadgets;`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ms, err := migrate.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(migratorURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("options", "-csearch_path=ext_late")
	u.RawQuery = q.Encode()
	db := open(t, u.String())
	defer func() { _ = db.Close() }()
	if _, err := (&migrate.Runner{DB: db, Migrations: ms, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatalf("extension migration as the migrator: %v", err)
	}
	for _, table := range []string{"ext_late.schema_migrations", "ext_late.schema_migrations_applied"} {
		var write, read bool
		if err := mig.QueryRowContext(ctx, `SELECT has_table_privilege($1, $2, 'INSERT, UPDATE, DELETE, TRUNCATE'),
			has_table_privilege($1, $2, 'SELECT')`, appRole, table).Scan(&write, &read); err != nil {
			t.Fatal(err)
		}
		if write || !read {
			t.Errorf("app role on %s: write %v, read %v; want read only", table, write, read)
		}
	}
	var dml bool
	if err := mig.QueryRowContext(ctx, `SELECT has_table_privilege($1, 'ext_late.gadgets', 'SELECT')
		AND has_table_privilege($1, 'ext_late.gadgets', 'INSERT')
		AND has_table_privilege($1, 'ext_late.gadgets', 'UPDATE')
		AND has_table_privilege($1, 'ext_late.gadgets', 'DELETE')`, appRole).Scan(&dml); err != nil {
		t.Fatal(err)
	}
	if !dml {
		t.Error("the extension's own table lost the app's DML (default privileges)")
	}
}

// rerunIsAtomic: the script runs again on every start while the API is
// connected. A superuser transaction holds the catalog row of a sequence, so
// the re-run stops at its sequence grants, after the table REVOKE ALL and
// GRANT. While it waits, the app must still see the privileges it had before
// the run: it reads its tables (no window without privileges, which failed a
// running API's queries with "permission denied") and still cannot write the
// console's identity tables (no window with the full DML grant before section
// 8 takes it back).
func rerunIsAtomic(ctx context.Context, t *testing.T, scratchAdmin string, app *sql.DB, rerun func() (string, error)) {
	t.Helper()
	root := open(t, scratchAdmin)
	holder, err := root.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback() }()
	var holderPID int
	if err := holder.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.ExecContext(ctx, `GRANT SELECT ON SEQUENCE admin_users_id_seq TO PUBLIC`); err != nil {
		t.Fatal(err)
	}

	type result struct {
		out string
		err error
	}
	done := make(chan result, 1)
	go func() {
		out, err := rerun()
		done <- result{out, err}
	}()

	// Wait until the re-run is blocked behind the holder.
	waiting := false
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if err := root.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case r := <-done:
			t.Fatalf("re-run finished without reaching the sequence grants: %v\n%s", r.err, r.out)
		default:
		}
	}
	if !waiting {
		t.Fatal("re-run never blocked on the held sequence")
	}

	if _, err := app.ExecContext(ctx, `SELECT count(*) FROM findings`); err != nil {
		t.Errorf("app lost its table privileges while the script re-ran: %v", err)
	}
	tx, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO admin_users (user_id) VALUES (NULL)`); err == nil {
		t.Error("app could write admin_users while the script re-ran")
	}
	_ = tx.Rollback()

	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("re-run failed: %v\n%s", r.err, r.out)
		}
	case <-time.After(time.Minute):
		t.Fatal("re-run did not finish after the holder let go")
	}
	exec1(ctx, t, app, `SELECT count(*) FROM findings`)
}
