package mcpoauth_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/tenant"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// countedDB opens the test database and counts the statements sent to it.
func countedDB(t *testing.T, schema ...string) (*postgres.DB, *atomic.Int64) {
	t.Helper()
	dsn := testdb.URL()
	if len(schema) > 0 {
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		q.Set("search_path", strings.Join(append(schema, "public"), ","))
		u.RawQuery = q.Encode()
		dsn = u.String()
	}
	c, err := pq.NewConnector(dsn)
	if err != nil {
		t.Fatal(err)
	}
	n := new(atomic.Int64)
	db := sql.OpenDB(countedConnector{c, n})
	t.Cleanup(func() { _ = db.Close() })
	return &postgres.DB{DB: db}, n
}

type countedConnector struct {
	driver.Connector
	n *atomic.Int64
}

func (c countedConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	return countedConn{conn, c.n}, err
}

type countedConn struct {
	driver.Conn
	n *atomic.Int64
}

func (c countedConn) BeginTx(ctx context.Context, o driver.TxOptions) (driver.Tx, error) {
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, o)
}

func (c countedConn) QueryContext(ctx context.Context, q string, a []driver.NamedValue) (driver.Rows, error) {
	c.n.Add(1)
	return c.Conn.(driver.QueryerContext).QueryContext(ctx, q, a)
}

func (c countedConn) ExecContext(ctx context.Context, q string, a []driver.NamedValue) (driver.Result, error) {
	c.n.Add(1)
	return c.Conn.(driver.ExecerContext).ExecContext(ctx, q, a)
}

// withRoles is the organization settings service with the role service wired,
// as the server wires it.
func (h *factorHarness) withRoles(db *postgres.DB) (*tenant.TenantService, *auth.AuthService) {
	h.t.Helper()
	orgs := postgres.NewTenantRepository(db)
	a := auth.NewAuthService(postgres.NewUserRepository(db), postgres.NewSessionRepository(db.DB), postgres.NewRefreshTokenRepository(db.DB), orgs, nil,
		config.AuthConfig{JWTSecret: "test-secret-test-secret-test-secret!"}, logger.NewNop())
	cipher, err := crypto.NewCipher([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		h.t.Fatal(err)
	}
	roles := accesscontrol.NewRoleService(postgres.NewRoleRepository(db), postgres.NewPermissionRepository(db), logger.NewNop())
	a.SetRoleService(roles)
	a.SetMFA(postgres.NewUserMFARepository(db), cipher, "OpenCTEM")
	a.SetMFAFloor(nil, roles)
	a.SetMFAAccess(postgres.NewMFAAccessRepository(db))
	ts := tenant.NewTenantService(orgs, logger.NewNop())
	ts.SetFactorAccess(a)
	return ts, a
}

// customRole gives user a role of the organization with this permission.
func (h *factorHarness) customRole(user shared.ID, permission string, fullData bool) {
	h.t.Helper()
	h.exec(`INSERT INTO user_roles (user_id, tenant_id, role_id) VALUES ($1, $2, $3)`, user.String(), h.tenant, h.newRole(permission, fullData))
}

// teamRole puts user in a team that carries a role with this permission; the
// person's own role stays member.
func (h *factorHarness) teamRole(user shared.ID, permission string) {
	h.t.Helper()
	team := uuid.NewString()
	h.exec(`INSERT INTO groups (id, tenant_id, name, slug) VALUES ($1, $2, 'Recruiters', $3)`, team, h.tenant, "g-"+team[:8])
	h.exec(`INSERT INTO group_role_bindings (tenant_id, group_id, role_id) VALUES ($1, $2, $3)`, h.tenant, team, h.newRole(permission, false))
	h.exec(`INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)`, team, user.String())
}

// catalogWithout is a schema whose permission catalog has one permission
// deactivated. Put before public it is what the services read, and other
// tests keep the real catalog.
func (h *factorHarness) catalogWithout(permission string) string {
	h.t.Helper()
	schema := "catalog_" + uuid.NewString()[:8]
	owner := testdb.OpenMigrator(h.t) // the app role cannot create a schema
	h.t.Cleanup(func() { _, _ = owner.ExecContext(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`) })
	for _, q := range []string{
		`CREATE SCHEMA ` + schema,
		`CREATE TABLE ` + schema + `.permissions AS SELECT * FROM public.permissions`,
		`UPDATE ` + schema + `.permissions SET is_active = false WHERE id = '` + permission + `'`,
		`GRANT USAGE ON SCHEMA ` + schema + ` TO PUBLIC`,
		`GRANT SELECT ON ` + schema + `.permissions TO PUBLIC`,
	} {
		if _, err := owner.ExecContext(context.Background(), q); err != nil {
			h.t.Fatal(err)
		}
	}
	return schema
}

func (h *factorHarness) newRole(permission string, fullData bool) string {
	h.t.Helper()
	id := uuid.NewString()
	h.exec(`INSERT INTO roles (id, tenant_id, slug, name, is_system, has_full_data_access) VALUES ($1, $2, $3, $3, false, $4)`, id, h.tenant, "r-"+id[:8], fullData)
	if permission != "" {
		h.exec(`INSERT INTO role_permissions (role_id, permission_id) VALUES ($1, $2)`, id, permission)
	}
	return id
}

// The number shown before "two-factor for administrators" is saved counts the
// same people the rule refuses afterwards, and does not ask once for each.
func TestTwoFactorImpactForAdministrators(t *testing.T) {
	h := newFactorHarness(t)
	ctx := context.Background()
	const retired = "team:roles:assign"
	db, queries := countedDB(t, h.catalogWithout(retired))
	orgs, a := h.withRoles(db)
	tid := shared.MustIDFromString(h.tenant)

	plain, _ := h.person("member", signIn{})
	reader, _ := h.person("member", signIn{})
	h.customRole(reader, "findings:read", false)
	inviter, _ := h.person("member", signIn{})
	h.customRole(inviter, "team:members:invite", false)
	everything, _ := h.person("member", signIn{})
	h.customRole(everything, "", true)
	admin, _ := h.person("admin", signIn{})
	viaTeam, _ := h.person("member", signIn{})
	h.teamRole(viaTeam, "team:members:invite")
	retiredOnly, _ := h.person("member", signIn{})
	h.customRole(retiredOnly, retired, false)
	covered := map[string]bool{"inviter": true, "full data": true, "administrator": true, "through a team": true}
	people := map[string]shared.ID{"through a team": viaTeam, "retired permission": retiredOnly, "member": plain, "reader": reader, "inviter": inviter, "full data": everything, "administrator": admin}
	keyOf := map[string]string{}
	for name, id := range people {
		keyOf[name] = h.key(id)
	}
	rule := tenant.UpdateSecuritySettingsInput{MFARequiredForAdmins: &on}

	queries.Store(0)
	_, keys, err := orgs.TwoFactorImpact(ctx, tid, rule)
	if err != nil {
		t.Fatal(err)
	}
	if keys != len(covered) {
		t.Errorf("%d keys counted, want %d: %v", keys, len(covered), covered)
	}
	if n := queries.Load(); n > 4 {
		t.Errorf("%d statements for seven people, want at most 4 for any number", n)
	}

	h.exec(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{security}', COALESCE(settings->'security', '{}'::jsonb) || '{"mfa_required_for_admins": true}') WHERE id = $1`, h.tenant)
	for name, id := range people {
		ok, err := a.ConnectionAllowed(ctx, id, tid, "none")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ok == covered[name] {
			t.Errorf("%s: allowed %v, want %v", name, ok, !covered[name])
		}
	}
	// Who is counted, not only how many.
	counted, _, err := a.EndWithoutFactor(ctx, tid, shared.ID{}, tenantdom.SecuritySettings{MFARequiredForAdmins: true}, true)
	if err != nil || counted != 0 {
		t.Errorf("ended %d connections, %v; want none", counted, err)
	}
	for name, id := range people {
		if got, want := h.keyStatus(keyOf[name]), map[bool]string{true: "revoked", false: "active"}[covered[name]]; got != want {
			t.Errorf("%s (%s): key %s, want %s", name, id, got, want)
		}
	}
}
