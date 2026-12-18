package bootstrapadmin

import (
	"bytes"
	"strings"
	"testing"
)

// connector-token refuses before any database work when the installer's
// token variable is empty, or a required setting is missing, and never
// echoes a token.
func TestConnectorToken_UsageRefusals(t *testing.T) {
	t.Setenv("TENABLE_CONNECTOR_ENROLLMENT_TOKEN", "")
	t.Setenv("APP_ENCRYPTION_KEY", "")
	var out, errw bytes.Buffer
	if rc := runConnectorToken([]string{"-from-env", "TENABLE_CONNECTOR_ENROLLMENT_TOKEN"}, &out, &errw); rc != 2 ||
		!strings.Contains(errw.String(), "TENABLE_CONNECTOR_ENROLLMENT_TOKEN is empty") {
		t.Fatalf("empty token variable: rc=%d %q", rc, errw.String())
	}
	const tok = "octe_Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4zAb7dEf0hIj3kLm6nO"
	t.Setenv("TENABLE_CONNECTOR_ENROLLMENT_TOKEN", tok)
	out.Reset()
	errw.Reset()
	if rc := runConnectorToken([]string{"-from-env", "TENABLE_CONNECTOR_ENROLLMENT_TOKEN", "-optional"}, &out, &errw); rc != 2 ||
		!strings.Contains(errw.String(), "APP_ENCRYPTION_KEY") {
		t.Fatalf("no encryption key: rc=%d %q", rc, errw.String())
	}
	if strings.Contains(out.String()+errw.String(), tok) {
		t.Fatal("the token was printed")
	}
	if rc := runConnectorToken([]string{"-bogus"}, &out, &errw); rc != 2 {
		t.Fatalf("unknown flag: rc=%d", rc)
	}
}
