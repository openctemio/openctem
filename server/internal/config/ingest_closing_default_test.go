package config

import (
	"strings"
	"testing"
)

// Closing by scan coverage, by a connector's "mitigated" and by VEX act by
// default (the organization's closing mode then decides); dry_run and off
// stay the operator's opt-out.
func TestLoad_IngestClosingDefaultsToEnforce(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("AUTH_JWT_SECRET", strings.Repeat("a", 64))
	for _, k := range []string{"INGEST_COVERAGE_AUTO_RESOLVE", "INGEST_SOURCE_RESOLVE", "INGEST_VEX"} {
		t.Setenv(k, "")
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for name, got := range map[string]string{
		"INGEST_COVERAGE_AUTO_RESOLVE": cfg.Ingest.CoverageAutoResolve,
		"INGEST_SOURCE_RESOLVE":        cfg.Ingest.SourceResolve,
		"INGEST_VEX":                   cfg.Ingest.VEX,
	} {
		if got != "enforce" {
			t.Errorf("default %s = %q, want enforce", name, got)
		}
	}

	t.Setenv("INGEST_COVERAGE_AUTO_RESOLVE", "dry_run")
	t.Setenv("INGEST_SOURCE_RESOLVE", "off")
	t.Setenv("INGEST_VEX", "dry_run")
	cfg, err = Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Ingest.CoverageAutoResolve != "dry_run" || cfg.Ingest.SourceResolve != "off" || cfg.Ingest.VEX != "dry_run" {
		t.Errorf("an operator's opt-out is not kept: %q %q %q", cfg.Ingest.CoverageAutoResolve, cfg.Ingest.SourceResolve, cfg.Ingest.VEX)
	}
}
