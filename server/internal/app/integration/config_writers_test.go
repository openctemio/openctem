package integration

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// UpdateIntegration is the one path that changes a stored integration's
// config, and it asks for the keys again when the CA changes. A new writer
// of the config has to apply the same rule, so it shows up here.
func TestIntegrationConfigHasOneUpdatePath(t *testing.T) {
	sqlWrite := regexp.MustCompile("UPDATE integrations\\s+SET[^`]*?\\bconfig = ")
	sets, writes := map[string]int{}, map[string]int{}
	root := filepath.Join("..", "..", "..")
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			src, name := string(raw), filepath.ToSlash(strings.TrimPrefix(path, root+string(filepath.Separator)))
			if n := strings.Count(src, "intg.SetConfig("); n > 0 {
				sets[name] = n
			}
			if n := len(sqlWrite.FindAllString(src, -1)); n > 0 {
				writes[name] = n
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// One at creation, two in UpdateIntegration (Tenable and the others).
	wantSets := map[string]int{"internal/app/integration/service.go": 3}
	// Update and SaveConnectorSettings store what the service set.
	wantWrites := map[string]int{"internal/infra/postgres/integration_repository.go": 2}
	if !maps.Equal(sets, wantSets) || !maps.Equal(writes, wantWrites) {
		t.Fatalf("config writers changed (apply the CA rule to a new one): SetConfig %v, SQL %v", sets, writes)
	}
}
