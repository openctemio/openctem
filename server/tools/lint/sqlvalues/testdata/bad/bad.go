// Package bad holds the shapes the sqlvalues lint reports and the ones it
// must leave alone. It is compiled only by the lint's test.
package bad

import (
	"fmt"
	"strings"

	"github.com/lib/pq"
)

const active = "active"

// Queries builds SQL in every shape.
func Queries(id, name string, b *strings.Builder) []string {
	out := []string{
		// Reported.
		pq.QuoteLiteral(id),
		fmt.Sprintf("SELECT 1 FROM t WHERE id = '%s'", id),
		fmt.Sprintf(`SELECT 1 FROM t WHERE name LIKE '%%%v%%'`, name),
		fmt.Sprintf("SELECT x FROM t WHERE a = ANY(ARRAY['%[1]s']::uuid[])", id),
		// Left alone: constants, bound placeholders, an apostrophe in a
		// comment, and text that is not SQL.
		pq.QuoteLiteral(active),
		pq.QuoteLiteral("x"),
		fmt.Sprintf("SELECT 1 FROM t WHERE id = $%d", 1),
		fmt.Sprintf("SELECT %s FROM t -- the caller's columns\nWHERE %s", name, id),
		fmt.Sprintf("asset '%s' not found", name),
	}
	fmt.Fprintf(b, " WHEN '%s' THEN 1", name) // reported
	quote := pq.QuoteLiteral                  // reported: used as a value
	return append(out, quote(id), fmt.Errorf("no row WHERE id = '%s'", id).Error())
}
