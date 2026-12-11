package sensor

import (
	"strings"
	"testing"
)

// A generated install file is handed to a tenant. It must not tell them to
// edit an operator file on the API host: they cannot reach it, and the path
// leaks how the platform is deployed.
func TestBuiltinTemplatesCarryNoOperatorNotes(t *testing.T) {
	for name, body := range builtinTemplates {
		for _, bad := range []string{"configs/sensor-products", "on the API host", "SENSOR_CONFIG_TEMPLATES_DIR"} {
			if strings.Contains(body, bad) {
				t.Errorf("template %s mentions %q: operator notes do not belong in a tenant's install file", name, bad)
			}
		}
	}
}
