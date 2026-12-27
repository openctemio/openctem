package aimask

import (
	"strings"
	"testing"
)

// A host is masked whatever stands before it.
func TestMask_HostAfterASign(t *testing.T) {
	m := newMasker(t, FullPolicy())
	for _, text := range []string{"dig AXFR @ns2.partner.org", "names: *.partner.org", "_dmarc.partner.org TXT", "_sip._tcp.partner.org",
		"--partner.org", "@partner.org"} {
		if got := m.MaskText(text); strings.Contains(got, "partner") {
			t.Errorf("%q: %q", text, got)
		}
	}
	policy := FullPolicy()
	policy.Emails = false
	if got := newMasker(t, policy).MaskText("jo@partner.org"); got != "jo@partner.org" {
		t.Errorf("an e-mail address the policy leaves readable: %q", got)
	}
}
