package integration

// The MCP policy notice names, by id, the organizations whose list has
// mcp:write without mcp:work, and changes no row.

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestMigrationMCPPolicyWideScopeNotice(t *testing.T) {
	dsn := testdb.AdminURL()
	if dsn == "" {
		testdb.Skipf(t, "DATABASE_URL not set")
	}
	const dir = "../../migrations"
	priv := testdb.PrivateDatabase(t, "mpn", dir)
	var dbName string
	if err := priv.QueryRowContext(t.Context(), `SELECT current_database()`).Scan(&dbName); err != nil {
		t.Fatal(err)
	}
	pu, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	pu.Path = "/" + dbName
	files, err := filepath.Glob(dir + "/*_mcp_policy_wide_scope_notice.up.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("migration file: %v %v", files, err)
	}
	up, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var notices []string
	base, err := pq.NewConnector(pu.String())
	if err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(pq.ConnectorWithNoticeHandler(base, func(n *pq.Error) {
		mu.Lock()
		defer mu.Unlock()
		notices = append(notices, n.Message)
	}))
	t.Cleanup(func() { _ = db.Close() })
	ids := map[string]string{}
	for name, settings := range map[string]string{
		"write alone":     `{"mcp": {"scopes": ["mcp:findings.read", "mcp:write"]}}`,
		"write and work":  `{"mcp": {"scopes": ["mcp:work", "mcp:write"]}}`,
		"neither":         `{"mcp": {"scopes": ["mcp:read"]}}`,
		"no list":         `{"mcp": {"any_client": true}}`,
		"empty list":      `{"mcp": {"scopes": null}}`,
		"no MCP settings": `{}`,
	} {
		ids[name] = shared.NewID().String()
		if _, err := db.ExecContext(t.Context(), `INSERT INTO tenants (id, name, slug, settings) VALUES ($1, $2, $2, $3::jsonb)`,
			ids[name], "mpn-"+ids[name], settings); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (s string) {
		t.Helper()
		if err := db.QueryRowContext(t.Context(), `SELECT md5(string_agg(t::text, ',' ORDER BY id)) FROM tenants t`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := state()
	if _, err := db.ExecContext(t.Context(), string(up)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	all := strings.Join(notices, "\n")
	mu.Unlock()
	for name, id := range ids {
		if got, want := strings.Contains(all, id), name == "write alone"; got != want {
			t.Errorf("%s: reported %v, want %v\n%s", name, got, want, all)
		}
	}
	if !strings.Contains(all, "1 organization(s)") {
		t.Errorf("no count:\n%s", all)
	}
	if state() != before {
		t.Error("the notice changed an organization")
	}
}
