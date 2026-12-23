package unit

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Every ingest and connection pool setting the API reads reaches the api
// container from .env. Each is passed with an empty default, so an unset
// value keeps the API's own default. The names come from the settings
// registry: a new setting of these families cannot be forgotten here.
func TestDeployComposePassesIngestAndPoolSettingsToAPI(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &compose); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile("../../internal/config/env_registry.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var registry struct {
		Variables []struct {
			Name      string `yaml:"name"`
			Component string `yaml:"component"`
		} `yaml:"vars"`
	}
	if err := yaml.Unmarshal(raw, &registry); err != nil {
		t.Fatal(err)
	}
	example, err := os.ReadFile("../../deploy/.env.example")
	if err != nil {
		t.Fatal(err)
	}

	family := regexp.MustCompile(`^(INGEST_.+|DB_MAX_.+_CONNS|DB_INGEST_MAX_CONNS)$`)
	env, seen := compose.Services["api"].Environment, 0
	for _, v := range registry.Variables {
		if v.Component != "api" || !family.MatchString(v.Name) {
			continue
		}
		seen++
		want := "${" + v.Name + ":-}"
		if got, ok := env[v.Name]; !ok || got != want {
			t.Errorf("api environment %s = %q (present %v), want %q", v.Name, got, ok, want)
		}
		if !strings.Contains(string(example), "\n# "+v.Name+"=") {
			t.Errorf(".env.example does not list %s", v.Name)
		}
	}
	if seen < 12 {
		t.Fatalf("found %d settings in the registry, want at least 12: the file's shape changed", seen)
	}
}
