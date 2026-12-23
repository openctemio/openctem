package adminbootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/password"
)

// everydayAccount is an administrator whose sign-in account is a person's own:
// a member of an organization who wrote a comment there.
type everydayAccount struct {
	email, user, tenant, comment, admin, hash string
}

func execAll(t *testing.T, db *sql.DB, stmts [][]any) {
	t.Helper()
	for _, s := range stmts {
		q, _ := s[0].(string)
		if _, err := db.ExecContext(context.Background(), q, s[1:]...); err != nil {
			t.Fatalf("%.70s: %v", q, err)
		}
	}
}

func seedEverydayAccount(t *testing.T, db *sql.DB, memberStatus string) everydayAccount {
	t.Helper()
	id := uuid.New().String()
	a := everydayAccount{email: "member-" + id[:8] + "@example.com", user: id, tenant: uuid.New().String(),
		comment: uuid.New().String(), admin: uuid.New().String()}
	finding, session := uuid.New().String(), uuid.New().String()
	var err error
	if a.hash, err = password.New().Hash("Everyday-pass-1!"); err != nil {
		t.Fatal(err)
	}
	execAll(t, db, [][]any{
		{`INSERT INTO users (id, email, name, password_hash, auth_provider, status, email_verified) VALUES ($1, $2, 'Member', $3, 'local', 'active', true)`, a.user, a.email, a.hash},
		{`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Example', $2)`, a.tenant, "boot-" + a.tenant},
		{`INSERT INTO tenant_members (tenant_id, user_id, role, status) VALUES ($1, $2, 'member', $3)`, a.tenant, a.user, memberStatus},
		{`INSERT INTO findings (id, tenant_id, source, severity, status, title, fingerprint, tool_name, message)
			VALUES ($1::uuid, $2, 'dast', 'low', 'new', 't', $1::text, 't', 'm')`, finding, a.tenant},
		{`INSERT INTO finding_comments (id, tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, $4, 'checked by hand')`, a.comment, a.tenant, finding, a.user},
		{`INSERT INTO user_mfa (user_id, secret_encrypted, enabled) VALUES ($1, 'x', true)`, a.user},
		{`INSERT INTO sessions (id, user_id, access_token_hash, status, expires_at) VALUES ($1, $2, $3, 'active', NOW() + interval '1 day')`, session, a.user, "h-" + session},
		{`INSERT INTO admin_users (id, email, name, role, is_active, user_id, password_change_required, created_at, updated_at)
			VALUES ($1, $2, 'Member', 'ops_admin', TRUE, $3, FALSE, NOW(), NOW())`, a.admin, a.email, a.user},
		{`INSERT INTO admin_credentials (admin_id, mfa_secret_encrypted, mfa_enabled) VALUES ($1, 'x', true)`, a.admin},
	})
	return a
}

func countRows(t *testing.T, db *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("%.70s: %v", q, err)
	}
	return n
}

// Replacing an administrator who signs in with their own account replaces the
// administrator only. The account belongs to the person and to organizations:
// it, its password, second factor and sessions, the membership and what they
// wrote stay, whether they are still a member or used to be.
func TestForce_KeepsAPersonsAccount_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "adminbootstrap_keep", "../../migrations")
	if _, err := runOpts(t, db, Options{Email: "root@example.com", NoBackup: true}); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"active", "offboarded"} {
		t.Run(status, func(t *testing.T) {
			a := seedEverydayAccount(t, db, status)
			out, err := runOpts(t, db, Options{Email: a.email, NoBackup: true, Force: true, Yes: true})
			if err != nil {
				t.Fatalf("force: %v", err)
			}
			for what, n := range map[string]int{
				"the account with its password": countRows(t, db, `SELECT count(*) FROM users WHERE id = $1 AND password_hash = $2`, a.user, a.hash),
				"the membership":                countRows(t, db, `SELECT count(*) FROM tenant_members WHERE user_id = $1 AND tenant_id = $2`, a.user, a.tenant),
				"the comment and its author":    countRows(t, db, `SELECT count(*) FROM finding_comments WHERE id = $1 AND author_id = $2`, a.comment, a.user),
				"the second factor":             countRows(t, db, `SELECT count(*) FROM user_mfa WHERE user_id = $1 AND enabled`, a.user),
				"the session":                   countRows(t, db, `SELECT count(*) FROM sessions WHERE user_id = $1 AND status = 'active'`, a.user),
			} {
				if n != 1 {
					t.Errorf("%s is gone or changed", what)
				}
			}
			got := getAdmin(t, db, a.email)
			if got == nil || got.ID == a.admin || got.UserID != a.user || got.Role != "ops_admin" || !got.Active {
				t.Fatalf("administrator after -force: %+v", got)
			}
			if n := countRows(t, db, `SELECT count(*) FROM admin_users WHERE id = $1 AND NOT password_change_required`, got.ID); n != 1 {
				t.Error("the person would have to change a password nobody reset")
			}
			if n := countRows(t, db, `SELECT count(*) FROM admin_credentials WHERE admin_id = $1 OR admin_id = $2`, a.admin, got.ID); n != 0 {
				t.Error("the console second factor was not reset")
			}
			// No password was made, so none is shown.
			if strings.Contains(out, "Password: Oc") || !strings.Contains(out, "Password: unchanged") {
				t.Errorf("output:\n%s", out)
			}
			rows := auditRows(t, db)
			if last := rows[len(rows)-1]; last.Action != AuditActionAdminReplaced || last.Meta["sign_in_account"] != "unchanged" || last.Meta["replaced_admin_id"] != a.admin {
				t.Errorf("audit entry: %+v", last)
			}
			verifyChain(t, db)
		})
	}
}

// An account that exists only for the console is kept too, with whatever
// refers to it, but its sign-in is reset: new temporary password, no old
// second factor, session, linked identity or reset link.
func TestForce_ResetsAConsoleOnlyAccount_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "adminbootstrap_reset", "../../migrations")
	ctx := context.Background()
	const email = "root@example.com"
	if _, err := runOpts(t, db, Options{Email: email, NoBackup: true}); err != nil {
		t.Fatal(err)
	}
	before := getAdmin(t, db, email)
	session, tenant, finding := uuid.New().String(), uuid.New().String(), uuid.New().String()
	execAll(t, db, [][]any{
		{`UPDATE users SET password_reset_token = 'old-link', password_reset_expires_at = NOW() + interval '1 day', failed_login_attempts = 5,
			locked_until = NOW() + interval '1 hour', status = 'suspended' WHERE id = $1`, before.UserID},
		{`INSERT INTO user_mfa (user_id, secret_encrypted, enabled) VALUES ($1, 'x', true)`, before.UserID},
		{`INSERT INTO sessions (id, user_id, access_token_hash, status, expires_at) VALUES ($1, $2, $3, 'active', NOW() + interval '1 day')`, session, before.UserID, "h-" + session},
		{`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Example', $2)`, tenant, "boot-" + tenant},
		{`INSERT INTO findings (id, tenant_id, source, severity, status, title, fingerprint, tool_name, message)
			VALUES ($1::uuid, $2, 'dast', 'low', 'new', 't', $1::text, 't', 'm')`, finding, tenant},
		{`INSERT INTO finding_comments (tenant_id, finding_id, author_id, content) VALUES ($1, $2, $3, 'from support')`, tenant, finding, before.UserID},
	})
	out, err := runOpts(t, db, Options{Email: email, NoBackup: true, Force: true, Yes: true})
	if err != nil {
		t.Fatalf("force: %v", err)
	}
	got := getAdmin(t, db, email)
	if got == nil || got.ID == before.ID || got.UserID != before.UserID {
		t.Fatalf("administrator %+v, before %+v", got, before)
	}
	_, temp, ok := strings.Cut(out, "Password: ")
	if !ok {
		t.Fatalf("no temporary password:\n%s", out)
	}
	temp, _, _ = strings.Cut(temp, " ")
	var hash string
	if err := db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = $1 AND status = 'active' AND password_reset_token IS NULL
		AND locked_until IS NULL AND failed_login_attempts = 0`, before.UserID).Scan(&hash); err != nil {
		t.Fatalf("the account cannot sign in: %v", err)
	}
	if err := password.New().Verify(temp, hash); err != nil {
		t.Errorf("the temporary password does not work: %v", err)
	}
	if n := countRows(t, db, `SELECT count(*) FROM finding_comments WHERE author_id = $1`, before.UserID); n != 1 {
		t.Error("what the account wrote is gone")
	}
	if n := countRows(t, db, `SELECT count(*) FROM user_mfa WHERE user_id = $1`, before.UserID); n != 0 {
		t.Error("the old second factor still works")
	}
	if n := countRows(t, db, `SELECT count(*) FROM sessions WHERE user_id = $1 AND status = 'active'`, before.UserID); n != 0 {
		t.Error("an old session still works")
	}
	if n := countRows(t, db, `SELECT count(*) FROM admin_users WHERE id = $1 AND password_change_required`, got.ID); n != 1 {
		t.Error("the temporary password need not be changed")
	}
	verifyChain(t, db)
}

// Before it asks, the command says what it replaces and what it leaves alone.
func TestForce_SaysWhatItKeeps_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "adminbootstrap_say", "../../migrations")
	if _, err := runOpts(t, db, Options{Email: "root@example.com", NoBackup: true}); err != nil {
		t.Fatal(err)
	}
	a := seedEverydayAccount(t, db, "active")
	for _, c := range []struct {
		email string
		want  []string
	}{
		{a.email, []string{"replaces: the administrator entry and its console second factor",
			"keeps:    the account with its password, two-step sign-in, sessions, organizations and everything it wrote"}},
		{"root@example.com", []string{"replaces: the administrator entry, the password, the second factors and all sessions",
			"keeps:    the account and every record that names it"}},
	} {
		o := Options{Email: c.email, NoBackup: true, Force: true, Actor: Actor{OSUser: "alice", Hostname: "h"}, Confirm: func(string) bool { return false }}
		if err := o.Normalize(); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Run(context.Background(), db, o, &out); err == nil {
			t.Fatal("ran without the confirmation")
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%s: missing %q in:\n%s", c.email, w, out.String())
			}
		}
		if strings.Contains(out.String(), "DELETED") {
			t.Errorf("%s: still says it deletes:\n%s", c.email, out.String())
		}
	}
	if got := getAdmin(t, db, a.email); got == nil || got.ID != a.admin {
		t.Error("a refused replacement changed the administrator")
	}
}

// An account that joins an organization while the operator reads the text is
// not reset on the strength of what the text said.
func TestForce_AccountChangedMeanwhile_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "adminbootstrap_race", "../../migrations")
	const email = "root@example.com"
	if _, err := runOpts(t, db, Options{Email: email, NoBackup: true}); err != nil {
		t.Fatal(err)
	}
	before := getAdmin(t, db, email)
	tenant := uuid.New().String()
	_, err := runOpts(t, db, Options{Email: email, NoBackup: true, Force: true, Confirm: func(string) bool {
		execAll(t, db, [][]any{
			{`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Example', $2)`, tenant, "boot-" + tenant},
			{`INSERT INTO tenant_members (tenant_id, user_id, role, status) VALUES ($1, $2, 'member', 'active')`, tenant, before.UserID},
		})
		return true
	}})
	if err == nil || !strings.Contains(err.Error(), "changed while this command ran") {
		t.Fatalf("got %v", err)
	}
	if got := getAdmin(t, db, email); got == nil || got.ID != before.ID {
		t.Error("the administrator was replaced anyway")
	}
	if errors.Is(err, errLastSuperAdmin) {
		t.Error("wrong reason")
	}
}
