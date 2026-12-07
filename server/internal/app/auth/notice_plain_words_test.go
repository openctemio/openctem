package auth

import "testing"

func TestSAMLExpiringTitle(t *testing.T) {
	if got := samlExpiringTitle(1); got != "The SAML identity provider certificate expires in 1 day" {
		t.Errorf("%q", got)
	}
	if got := samlExpiringTitle(0); got != "The SAML identity provider certificate expires in 1 day" {
		t.Errorf("zero: %q", got)
	}
	if got := samlExpiringTitle(30); got != "The SAML identity provider certificate expires in 30 days" {
		t.Errorf("%q", got)
	}
}
