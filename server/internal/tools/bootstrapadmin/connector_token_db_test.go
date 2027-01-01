package bootstrapadmin

import (
	"bytes"
	"database/sql"
	"net/url"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/testdb"
)

// With several organizations the installer's token is registered only for
// the one a platform owner chose, and nothing is written before that.
func TestConnectorToken_NamedOrganization_DB(t *testing.T) {
	db := testdb.PrivateDatabase(t, "connector_token", "../../../migrations")
	var name string
	if err := db.QueryRowContext(t.Context(), `SELECT current_database()`).Scan(&name); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(testdb.AdminURL())
	if err != nil {
		t.Fatal("parse the database URL")
	}
	u.Path = "/" + name
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, org := range []string{"a", "b"} {
		exec(`INSERT INTO tenants (id, name, slug) VALUES (md5($1::text)::uuid, $1::text, 'token-' || $1)`, org)
		exec(`INSERT INTO users (id, email, name) VALUES (md5('u' || $1)::uuid, $1 || '@example.com', $1)`, org)
		exec(`INSERT INTO tenant_members (tenant_id, user_id, role, status) VALUES (md5($1::text)::uuid, md5('u' || $1)::uuid, 'owner', 'active')`, org)
		exec(`INSERT INTO user_roles (tenant_id, user_id, role_id) VALUES (md5($1::text)::uuid, md5('u' || $1)::uuid,
			'00000000-0000-0000-0000-000000000001') ON CONFLICT DO NOTHING`, org)
	}
	const tok = "octe_Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7dEf0hIj3kLm6nO"
	t.Setenv("TENABLE_CONNECTOR_ENROLLMENT_TOKEN", tok)
	t.Setenv("APP_ENCRYPTION_KEY", strings.Repeat("0123456789abcdef", 4))
	t.Setenv("SENSOR_KEY_PEPPER", "")
	run := func() (int, string) {
		var out, errw bytes.Buffer
		rc := runConnectorToken([]string{"-db", u.String(), "-from-env", "TENABLE_CONNECTOR_ENROLLMENT_TOKEN"}, &out, &errw)
		if strings.Contains(out.String()+errw.String(), tok) {
			t.Fatal("the token was printed")
		}
		return rc, errw.String()
	}
	tokens := func(org string) (n int) {
		t.Helper()
		err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM sensor_enrollment_tokens WHERE tenant_id = md5($1::text)::uuid`, org).Scan(&n)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	rc, msg := run()
	if rc != exitConnectorNotApplicable || !strings.Contains(msg, "choose the organization") {
		t.Fatalf("several organizations, none chosen: rc=%d %q", rc, msg)
	}
	var stored sql.NullString
	err = db.QueryRowContext(t.Context(), `SELECT (SELECT value::text FROM platform_settings WHERE key = 'connector.tenable_sc_bundled')`).Scan(&stored)
	if err != nil || stored.Valid || tokens("a")+tokens("b") != 0 {
		t.Fatalf("something was written: setting %v, %d tokens, %v", stored.Valid, tokens("a")+tokens("b"), err)
	}

	exec(`INSERT INTO platform_settings (key, value) VALUES ('connector.tenable_sc_bundled',
		jsonb_build_object('tenant_id', md5('b')::uuid::text, 'named', true, 'named_by', 'platform-owner'))`)
	if rc, msg := run(); rc != 0 {
		t.Fatalf("chosen organization: rc=%d %q", rc, msg)
	}
	if tokens("a") != 0 || tokens("b") != 1 {
		t.Fatalf("tokens: a=%d b=%d, want the chosen organization only", tokens("a"), tokens("b"))
	}
}
