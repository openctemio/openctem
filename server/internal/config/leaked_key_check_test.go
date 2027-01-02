package config

import "testing"

// The server can forbid checking whether leaked keys still work. A value that
// is not a boolean stops startup: it is never read as "not forbidden".
func TestLeakedKeyCheckDisabledValue(t *testing.T) {
	for value, ok := range map[string]bool{"true": true, "false": true, "": true, "yes please": false} {
		_, err := checkEnvironment(Registry(), []string{"LEAKED_KEY_CHECK_DISABLED=" + value}, nil)
		if (err == nil) != ok {
			t.Errorf("value %q: err = %v, want ok=%v", value, err, ok)
		}
	}
	if _, known := Registry().Lookup("LEAKED_KEY_CHECK_DISABLED"); !known {
		t.Error("LEAKED_KEY_CHECK_DISABLED is not in the env registry")
	}
}
