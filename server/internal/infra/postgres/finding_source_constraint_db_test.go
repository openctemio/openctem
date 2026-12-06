package postgres

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The database's list of finding sources (chk_findings_source) is exactly
// the list the API accepts (vulnerability.FindingSource.IsValid): every
// value the API writes is stored, and the database holds no value the API
// refuses and reads back as no source. It allowed 'api', a channel rather
// than a technique (decision 004-finding-provenance).
func TestFindingSourceConstraintMatchesDomain(t *testing.T) {
	db := openScanRecDB(t)
	var def string
	if err := db.QueryRowContext(context.Background(),
		`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'chk_findings_source' AND conrelid = 'findings'::regclass`).
		Scan(&def); err != nil {
		t.Fatal(err)
	}
	var inDB []string
	for _, m := range regexp.MustCompile(`'([a-z_]+)'`).FindAllStringSubmatch(def, -1) {
		inDB = append(inDB, m[1])
	}
	sort.Strings(inDB)

	accepted := []string{string(vulnerability.FindingSourceSARIF), string(vulnerability.FindingSourceSCATool)}
	for _, s := range vulnerability.AllFindingSources() {
		accepted = append(accepted, string(s))
	}
	sort.Strings(accepted)

	if strings.Join(inDB, ",") != strings.Join(accepted, ",") {
		t.Fatalf("chk_findings_source and the API disagree:\n  database: %v\n  API:      %v", inDB, accepted)
	}
	for _, s := range inDB {
		if !vulnerability.FindingSource(s).IsValid() {
			t.Fatalf("the database allows %q, which the API refuses", s)
		}
	}
}
