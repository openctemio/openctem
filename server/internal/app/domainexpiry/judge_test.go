package domainexpiry

import (
	"testing"
	"time"

	exposuredom "github.com/openctemio/openctem/server/pkg/domain/exposure"
)

var testNow = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

func stamp(t time.Time) string { return t.Format(time.RFC3339) }

// The rules of docs/specs/easm-domain-expiry.md, one row per case.
func TestJudge(t *testing.T) {
	const day = 24 * time.Hour
	registry := func(date, lookedUp time.Time, statuses ...string) Registration {
		return Registration{ExpiresAt: stamp(date), RegistryExpiresAt: stamp(date), LookedUpAt: lookedUp, Statuses: statuses}
	}
	in := func(d time.Duration) time.Time { return testNow.Add(d) }
	past := in(-3 * day)
	cases := []struct {
		name string
		reg  Registration
		want Outcome
		sev  exposuredom.Severity
		form Reason
	}{
		{"31 days ahead", registry(in(31*day), testNow), OutcomeFine, "", ""},
		{"30 days ahead", registry(in(30*day), testNow), OutcomeExpiring, exposuredom.SeverityMedium, ""},
		{"8 days ahead", registry(in(8*day), testNow), OutcomeExpiring, exposuredom.SeverityMedium, ""},
		{"7 days ahead", registry(in(7*day), testNow), OutcomeExpiring, exposuredom.SeverityHigh, ""},
		{"1 day ahead", registry(in(day), testNow), OutcomeExpiring, exposuredom.SeverityHigh, ""},

		{"past, still shown 24 hours later", registry(past, past.Add(day), "active"), OutcomeExpired, exposuredom.SeverityCritical, ""},
		{"redemption period with next year's date", registry(in(330*day), testNow, "redemption period"), OutcomeExpired, exposuredom.SeverityCritical, ReasonReleasing},
		{"pending delete without a date", Registration{Statuses: []string{"Pending Delete"}, LookedUpAt: testNow}, OutcomeExpired, exposuredom.SeverityCritical, ReasonReleasing},
		{"past and no longer registered", Registration{ExpiresAt: stamp(past), LookupStatus: "not_registered", LookedUpAt: testNow}, OutcomeExpired, exposuredom.SeverityCritical, ReasonUnregistered},
		{"no longer registered, date far ahead", Registration{ExpiresAt: stamp(in(300 * day)), LookupStatus: "not_registered", LookedUpAt: testNow}, OutcomeFine, "", ""},
		{"no longer registered, no date", Registration{LookupStatus: "not_registered", LookedUpAt: testNow}, OutcomeUnknown, "", ""},

		{"past, last lookup before the date", registry(past, past.Add(-day)), OutcomeExpiring, exposuredom.SeverityHigh, ReasonPassed},
		{"past, lookup 23 hours later", registry(past, past.Add(23*time.Hour)), OutcomeExpiring, exposuredom.SeverityHigh, ReasonPassed},
		{"past, never looked up", Registration{ExpiresAt: stamp(past)}, OutcomeExpiring, exposuredom.SeverityHigh, ReasonPassed},
		{"past, auto renew period", registry(past, testNow, "auto renew period"), OutcomeExpiring, exposuredom.SeverityHigh, ReasonPassed},
		{"past, the later answer has no date", Registration{ExpiresAt: stamp(past), LookedUpAt: testNow, Statuses: []string{"active"}}, OutcomeExpiring, exposuredom.SeverityHigh, ReasonPassed},
		{"past, the registry has no lookup service", Registration{ExpiresAt: stamp(past), LookupStatus: "registry_has_no_rdap", LookedUpAt: testNow}, OutcomeExpiring, exposuredom.SeverityHigh, ReasonPassed},

		{"no date", Registration{LookedUpAt: testNow, Statuses: []string{"active"}}, OutcomeUnknown, "", ""},
		{"unreadable date", Registration{ExpiresAt: "next spring"}, OutcomeUnknown, "", ""},
		{"zero date", Registration{ExpiresAt: "0001-01-01T00:00:00Z"}, OutcomeUnknown, "", ""},
		{"a typed day", Registration{ExpiresAt: "2027-03-20"}, OutcomeExpiring, exposuredom.SeverityMedium, ""},
		{"renewed, auto renew period", registry(in(364*day), testNow, "auto renew period"), OutcomeFine, "", ""},
		{"the registry's date wins over a typed one", Registration{ExpiresAt: stamp(in(5 * day)), RegistryExpiresAt: stamp(in(400 * day)), LookedUpAt: testNow}, OutcomeFine, "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Judge(c.reg, testNow)
			if got.Outcome != c.want || got.Severity != c.sev || got.Reason != c.form {
				t.Fatalf("got %s %q %q, want %s %q %q", got.Outcome, got.Severity, got.Reason, c.want, c.sev, c.form)
			}
		})
	}
}
