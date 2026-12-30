package postgres

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The run that closed a finding is read by its id, once per finding. Compared
// as text, every finding would read all runs of the repository.
func TestReopenForCIRun_ReadsTheClosingRunByID(t *testing.T) {
	db := openSensorDB(t)
	rows, err := db.QueryContext(context.Background(), `EXPLAIN `+autoReopenForRunQuery,
		shared.NewID().String(), pq.Array([]string{"fp-1"}), 3600.0, time.Now(), shared.NewID().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// The id is compared as a uuid with the result of the subquery, which
	// PostgreSQL 17 and later print in place and 16 prints as the parameter
	// the InitPlan returns. A comparison as text prints as (id)::text.
	p := plan.String()
	byID := strings.Contains(p, "(id = (InitPlan")
	for _, m := range regexp.MustCompile(`InitPlan \d+ \(returns (\$\d+)\)`).FindAllStringSubmatch(p, -1) {
		byID = byID || strings.Contains(p, "(id = "+m[1]+")")
	}
	if !byID {
		t.Errorf("the closing run is not read by its id:\n%s", p)
	}
}
