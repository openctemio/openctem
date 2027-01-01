package unit

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Prepared figures are kept current by triggers
// (docs/specs/prepared-cve-figures.md, "What marks an asset"). Code that
// switches triggers off changes findings without a mark, so it is refused
// outside tests unless it is listed here.

var triggerSwitchOff = regexp.MustCompile(`(?i)disable\s+trigger|session_replication_role`)

var triggerSwitchOffAllowed = []string{
	// Ran before the figure tables existed.
	"migrations/003261_finding_sla_episode.up.sql",
	// Turned one updated_at trigger off while rewriting asset properties,
	// before the figure tables existed.
	"migrations/001185_normalise_asset_properties.up.sql",
	"migrations/001185_normalise_asset_properties.down.sql",
	// Measures trigger cost on a scratch database.
	"scripts/perf/dashboard_fact_triggers_bench.sql",
	// Seeds generated asset types on a scratch database.
	"cmd/gen-asset-types/main.go",
	// Test support.
	"internal/app/audit/chainclassify/chaintest/chaintest.go",
	"internal/testdb/migrator.go",
}

func TestNoTriggerSwitchOffOutsideTests(t *testing.T) {
	root := filepath.Join("..", "..")
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if name == "vendor" || name == "node_modules" || name == "tests" {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(name, "_test.go") || (!strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, ".sql")) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if triggerSwitchOff.Match(data) {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			found = append(found, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range found {
		if !slices.Contains(triggerSwitchOffAllowed, path) {
			t.Errorf("%s switches triggers off: figures would not be marked", path)
		}
	}
	for _, path := range triggerSwitchOffAllowed {
		if !slices.Contains(found, path) {
			t.Errorf("%s no longer switches triggers off: remove it from the list", path)
		}
	}
}
