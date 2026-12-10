package testdb

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
)

var faultIdent = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// InjectFault makes every op ("INSERT", "UPDATE" or "DELETE") on table fail
// for the rows whose column equals value (NEW for an insert or update, OLD
// for a delete), until the test ends. A test of a multi-statement write
// uses it to make one statement fail and then checks that the statements
// before it rolled back.
//
// The trigger is DDL and goes through the migrator's connection (the app
// role cannot create objects). It matches only the rows the test names, so
// other packages writing the same table at the same time are not affected.
func InjectFault(t testing.TB, ctx context.Context, table, op, column, value string) {
	t.Helper()
	op = strings.ToUpper(op)
	if op != "INSERT" && op != "UPDATE" && op != "DELETE" {
		t.Fatalf("testdb.InjectFault: op %q", op)
	}
	if !faultIdent.MatchString(table) || !faultIdent.MatchString(column) {
		t.Fatalf("testdb.InjectFault: table %q or column %q is not a plain identifier", table, column)
	}
	ddl := OpenMigrator(t)
	name := "testfault_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	row := "NEW"
	if op == "DELETE" {
		row = "OLD"
	}
	stmts := []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				IF %s.%s::text = TG_ARGV[0] THEN RAISE EXCEPTION 'injected test failure'; END IF;
				RETURN %s;
			END $$`, name, row, column, row),
		fmt.Sprintf(`CREATE TRIGGER %s BEFORE %s ON %s FOR EACH ROW EXECUTE FUNCTION %s(%s)`,
			name, op, table, name, quoteLiteral(value)),
	}
	for _, s := range stmts {
		if _, err := ddl.ExecContext(ctx, s); err != nil {
			t.Fatalf("testdb.InjectFault: %v", err)
		}
	}
	t.Cleanup(func() {
		dropFault(ddl, table, name)
	})
}

func dropFault(ddl *sql.DB, table, name string) {
	ctx := context.Background()
	_, _ = ddl.ExecContext(ctx, fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON %s`, name, table))
	_, _ = ddl.ExecContext(ctx, fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, name))
}

func quoteLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
