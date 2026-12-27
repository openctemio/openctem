package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// The Compose file hands these settings to the API whether or not .env has
// them: missing and empty both arrive as "". An upgrade without them must
// start with exactly the configuration it had when they were not passed.
func TestLoad_EmptyComposeSettingsAreUnset(t *testing.T) {
	names := make([]string, 0, 12)
	for i := range Registry().Vars {
		n := Registry().Vars[i].Name
		if strings.HasPrefix(n, "INGEST_") || strings.HasPrefix(n, "DB_MAX_") || n == "DB_INGEST_MAX_CONNS" {
			names = append(names, n)
		}
	}
	if len(names) < 12 {
		t.Fatalf("found %d settings, want at least 12: %v", len(names), names)
	}
	t.Setenv("APP_ENV", "development")
	t.Setenv("AUTH_PROVIDER", "")
	t.Setenv("AUTH_JWT_SECRET", strings.Repeat("a", 64))
	load := func() *Config {
		t.Helper()
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		return cfg
	}
	for _, n := range names {
		t.Setenv(n, "") // restores the caller's value at the end
		_ = os.Unsetenv(n)
	}
	unset := load()
	for _, n := range names {
		t.Setenv(n, "")
	}
	empty := load()
	if !reflect.DeepEqual(unset.Database, empty.Database) || !reflect.DeepEqual(unset.Ingest, empty.Ingest) {
		t.Errorf("empty settings change the configuration:\nunset %+v %+v\nempty %+v %+v",
			unset.Database, unset.Ingest, empty.Database, empty.Ingest)
	}

	// A value a person wrote wrong stops the start and names the setting.
	t.Setenv("INGEST_WORKERS", "four")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "INGEST_WORKERS is not an integer") {
		t.Errorf("INGEST_WORKERS=four: %v, want an error that names it", err)
	}
}
