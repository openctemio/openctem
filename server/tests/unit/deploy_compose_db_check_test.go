package unit

import (
	"os"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// db-roles re-grants rights with this release's rules on whatever database it
// finds, and it runs before migrate, whose refusal of a newer release's
// database therefore comes too late: after a downgrade the grants were
// loosened. db-check (openctem-migrate check, the release's own migration
// files) has to pass first.
func TestDeployComposeChecksTheDatabaseBeforeDBRoles(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Services map[string]struct {
			Image     string    `yaml:"image"`
			Raw       yaml.Node `yaml:"command"`
			DependsOn map[string]struct {
				Condition string `yaml:"condition"`
			} `yaml:"depends_on"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if got := f.Services["db-roles"].DependsOn["db-check"].Condition; got != "service_completed_successfully" {
		t.Fatalf("db-roles waits on db-check with condition %q, want service_completed_successfully", got)
	}
	check := f.Services["db-check"]
	if check.Image == "" || check.Image != f.Services["migrate"].Image {
		t.Fatalf("db-check image %q is not migrate's %q: the check must use the files migrate runs", check.Image, f.Services["migrate"].Image)
	}
	if args := nodeText(&check.Raw); !slices.Contains(args, "check") || !slices.Contains(args, "-path=/migrations") {
		t.Fatalf("db-check runs %q, want openctem-migrate check", args)
	}
}
