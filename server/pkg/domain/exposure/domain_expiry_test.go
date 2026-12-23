package exposure

import "testing"

func TestDomainExpiryTypes(t *testing.T) {
	for _, et := range []EventType{EventTypeDomainExpiring, EventTypeDomainExpired} {
		if !et.IsValid() || !et.IsPositiveExposure() || et.Category() != CategoryDNS {
			t.Errorf("%s: valid %v, positive %v, category %s", et, et.IsValid(), et.IsPositiveExposure(), et.Category())
		}
	}
}

// The title says what happened to which domain, so the summary says what to do.
func TestDomainExpirySummaries(t *testing.T) {
	for _, c := range []struct {
		typ           EventType
		reason        string
		text, variant string
	}{
		{EventTypeDomainExpiring, "", "Renew it at the registrar", ""},
		{EventTypeDomainExpiring, "date passed", "Renew it at the registrar now", "passed"},
		{EventTypeDomainExpired, "", "Ask the registrar to restore it now", ""},
		{EventTypeDomainExpired, "being released", "Ask the registrar to restore it now", ""},
		{EventTypeDomainExpired, "not registered", "Register it again before someone else does", "unregistered"},
	} {
		s := SummaryOf(c.typ, "title", map[string]any{"domain": "example.com", "reason": c.reason})
		if s.Text != c.text || s.Variant != c.variant {
			t.Errorf("%s %q: %q (%q)", c.typ, c.reason, s.Text, s.Variant)
		}
	}
}
