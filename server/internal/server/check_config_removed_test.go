package server

import (
	"strings"
	"testing"
)

// -check-config and the start apply one list of rules: a setting the server
// refuses to start with is never reported as a valid configuration.
func TestCheckConfig_RefusesRemovedSettings(t *testing.T) {
	t.Setenv("APP_ENV", "development")
	t.Setenv("APP_ENCRYPTION_KEY", strings.Repeat("0123456789abcdef", 4))
	on, old := true, checkConfig
	checkConfig = &on
	t.Cleanup(func() { checkConfig = old })

	if rc := run(); rc != 0 {
		t.Fatalf("without the removed setting: exit %d, want 0", rc)
	}
	t.Setenv("ADMIN_AUDIT_SINK", "syslog")
	if rc := run(); rc != 1 {
		t.Fatalf("with a removed setting: exit %d, want 1 (the server would refuse to start)", rc)
	}
}
