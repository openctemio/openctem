package exposure

import "testing"

func TestDomainExpiryTypes(t *testing.T) {
	for _, et := range []EventType{EventTypeDomainExpiring, EventTypeDomainExpired} {
		if !et.IsValid() || !et.IsPositiveExposure() || et.Category() != CategoryDNS {
			t.Errorf("%s: valid %v, positive %v, category %s", et, et.IsValid(), et.IsPositiveExposure(), et.Category())
		}
	}
}

func TestDomainExpirySummaries(t *testing.T) {
	const domain, date = "example.com", "2027-03-01"
	for _, c := range []struct {
		typ           EventType
		reason        string
		text, variant string
	}{
		{EventTypeDomainExpiring, "", "example.com expires on 2027-03-01", ""},
		{EventTypeDomainExpiring, "date passed", "example.com passed its expiry date on 2027-03-01", "passed"},
		{EventTypeDomainExpired, "", "example.com expired on 2027-03-01", ""},
		{EventTypeDomainExpired, "being released", "example.com is about to be released by its registry", "releasing"},
		{EventTypeDomainExpired, "not registered", "example.com is no longer registered", "unregistered"},
	} {
		s := SummaryOf(c.typ, "title", map[string]any{"domain": domain, "expires_on": date, "reason": c.reason})
		if s.Text != c.text || s.Variant != c.variant {
			t.Errorf("%s %q: %q (%q)", c.typ, c.reason, s.Text, s.Variant)
		}
	}
}
