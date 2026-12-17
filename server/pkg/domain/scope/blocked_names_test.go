package scope

import (
	"errors"
	"regexp"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestNormalizeExceptionName(t *testing.T) {
	cases := []struct {
		in   string
		want string
		err  error
	}{
		{"Portal.Example.gov.xx.", "portal.example.gov.xx", nil},
		{"agency.gov", "agency.gov", nil},
		{"ministry.gc.ca", "ministry.gc.ca", nil},
		{"base.army.mil", "base.army.mil", nil},
		{"gov.xx", "", ErrExceptionTooWide},
		{"gov", "", ErrExceptionName},
		{"gc.ca", "", ErrExceptionTooWide},
		{"*.example.gov.xx", "", ErrExceptionName},
		{"example.com", "", ErrExceptionNotGovernment},
		{"203.0.113.5", "", ErrExceptionNotGovernment},
		{"", "", ErrExceptionName},
		{"a b.gov", "", ErrExceptionName},
	}
	for _, c := range cases {
		got, err := NormalizeExceptionName(c.in)
		if !errors.Is(err, c.err) || got != c.want {
			t.Errorf("NormalizeExceptionName(%q) = %q, %v; want %q, %v", c.in, got, err, c.want, c.err)
		}
	}
}

// testPolicy is a policy with one exception for tenant a.
func testPolicy(t *testing.T, now time.Time, ex ...NameException) *NamePolicy {
	t.Helper()
	p := NewNamePolicy()
	p.SetClock(func() time.Time { return now })
	p.Set(NameSnapshot{Exceptions: ex})
	return p
}

func TestGuardrails_GovernmentExceptions(t *testing.T) {
	now := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	a, b := shared.NewID(), shared.NewID()
	exact := NameException{TenantID: a, Name: "sub.example.gov.xx", ExpiresAt: now.Add(time.Hour)}
	wide := NameException{TenantID: a, Name: "agency.gov", Subdomains: true, ExpiresAt: now.Add(time.Hour)}
	expired := NameException{TenantID: a, Name: "old.example.gov.xx", ExpiresAt: now.Add(-time.Second)}
	g := DefaultGuardrails().WithNamePolicy(testPolicy(t, now, exact, wide, expired))

	cases := []struct {
		name    string
		g       Guardrails
		typ     TargetType
		pattern string
		want    error
	}{
		{"exact name, its organization", g.For(a), TargetTypeDomain, "sub.example.gov.xx", nil},
		{"exact URL, its organization", g.For(a), TargetTypeURL, "https://sub.example.gov.xx/login", nil},
		{"other organization", g.For(b), TargetTypeDomain, "sub.example.gov.xx", ErrGovernmentName},
		{"no organization", g, TargetTypeDomain, "sub.example.gov.xx", ErrGovernmentName},
		{"parent of the exact name", g.For(a), TargetTypeDomain, "example.gov.xx", ErrGovernmentName},
		{"sibling of the exact name", g.For(a), TargetTypeDomain, "other.example.gov.xx", ErrGovernmentName},
		{"child of the exact name", g.For(a), TargetTypeDomain, "deep.sub.example.gov.xx", ErrGovernmentName},
		{"wildcard over an exact exception", g.For(a), TargetTypeDomain, "*.sub.example.gov.xx", ErrGovernmentName},
		{"lookalike suffix", g.For(a), TargetTypeDomain, "xsub.example.gov.xx", ErrGovernmentName},
		{"subdomain exception, name", g.For(a), TargetTypeDomain, "agency.gov", nil},
		{"subdomain exception, wildcard", g.For(a), TargetTypeDomain, "*.agency.gov", nil},
		{"subdomain exception, child", g.For(a), TargetTypeDomain, "portal.agency.gov", nil},
		{"subdomain exception, other agency", g.For(a), TargetTypeDomain, "otheragency.gov", ErrGovernmentName},
		{"subdomain exception, the suffix", g.For(a), TargetTypeDomain, "*.gov", ErrPublicSuffix},
		{"expired exception", g.For(a), TargetTypeDomain, "old.example.gov.xx", ErrGovernmentName},
		{"repository on an excepted host", g.For(a), TargetTypeRepository, "git.agency.gov/team/*", nil},
	}
	for _, c := range cases {
		if err := c.g.CheckPattern(c.typ, c.pattern); !errors.Is(err, c.want) {
			t.Errorf("%s: CheckPattern(%s, %q) = %v, want %v", c.name, c.typ, c.pattern, err, c.want)
		}
	}

	// Dispatch: the same answers.
	disp := []struct {
		g      Guardrails
		target string
		want   bool
	}{
		{g.For(a), "sub.example.gov.xx", false},
		{g.For(a), "https://sub.example.gov.xx:8443/x", false},
		{g.For(a), "sub.example.gov.xx:443", false},
		{g.For(b), "sub.example.gov.xx", true},
		{g, "sub.example.gov.xx", true},
		{g.For(a), "example.gov.xx", true},
		{g.For(a), "old.example.gov.xx", true},
		{g.For(a), "*.sub.example.gov.xx", true},
		{g.For(a), "www.agency.gov", false},
	}
	for _, d := range disp {
		if got := d.g.Denies(d.target); got != d.want {
			t.Errorf("Denies(%q) tenant=%v = %v, want %v", d.target, d.g.tenant, got, d.want)
		}
	}
}

func TestGuardrails_ExceptionExpiresWithTheClock(t *testing.T) {
	now := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	a := shared.NewID()
	p := testPolicy(t, now, NameException{TenantID: a, Name: "sub.example.gov.xx", ExpiresAt: now.Add(time.Minute)})
	g := DefaultGuardrails().WithNamePolicy(p).For(a)
	if g.Denies("sub.example.gov.xx") {
		t.Fatal("an active exception must lift the rule")
	}
	p.SetClock(func() time.Time { return now.Add(time.Minute) })
	if !g.Denies("sub.example.gov.xx") || !errors.Is(g.CheckPattern(TargetTypeDomain, "sub.example.gov.xx"), ErrGovernmentName) {
		t.Fatal("an exception must stop at its expiry, at add and at dispatch, with no refresh")
	}
}

func TestGuardrails_GovernmentRuleOffAndOperatorNames(t *testing.T) {
	p := NewNamePolicy()
	g, _ := NewGuardrails(0, 0, []string{"env.example"})
	g = g.WithNamePolicy(p)
	p.Set(NameSnapshot{GovernmentRuleOff: true, Names: []string{"Console.Example"}})
	if err := g.CheckPattern(TargetTypeDomain, "*.agency.gov"); err != nil {
		t.Fatalf("rule off: %v", err)
	}
	for _, n := range []string{"a.console.example", "env.example"} {
		if err := g.CheckPattern(TargetTypeDomain, n); !errors.Is(err, ErrDenyList) {
			t.Errorf("operator name %q: %v, want DENY_LIST", n, err)
		}
	}
	// Hard-coded guardrails do not move with the policy.
	for _, c := range []struct {
		typ TargetType
		p   string
		err error
	}{
		{TargetTypeIPAddress, "169.254.169.254", ErrDenyList},
		{TargetTypeIPAddress, "127.0.0.1", ErrDenyList},
		{TargetTypeCIDR, "0.0.0.0/0", ErrDenyList},
		{TargetTypeDomain, "*.com", ErrPublicSuffix},
		{TargetTypeDomain, "*.amazonaws.com", ErrPublicSuffix},
		{TargetTypeCIDR, "8.0.0.0/15", ErrCIDRTooLarge},
	} {
		if err := g.CheckPattern(c.typ, c.p); !errors.Is(err, c.err) {
			t.Errorf("%q: %v, want %v", c.p, err, c.err)
		}
	}
	// An exception never lifts the operator's own names.
	a := shared.NewID()
	p.Set(NameSnapshot{Names: []string{"example.gov.xx"}, Exceptions: []NameException{
		{TenantID: a, Name: "sub.example.gov.xx", ExpiresAt: time.Now().Add(time.Hour)},
	}})
	if err := g.For(a).CheckPattern(TargetTypeDomain, "sub.example.gov.xx"); !errors.Is(err, ErrDenyList) {
		t.Fatalf("operator name with an exception: %v, want DENY_LIST", err)
	}
}

func TestPlatformNamePolicy_ReachesDefaultGuardrails(t *testing.T) {
	p := NewNamePolicy()
	SetPlatformNamePolicy(p)
	t.Cleanup(func() { SetPlatformNamePolicy(nil) })
	g := DefaultGuardrails() // built once, reads every later change
	if !g.Denies("portal.agency.gov") {
		t.Fatal("rule on by default")
	}
	p.Set(NameSnapshot{GovernmentRuleOff: true})
	if g.Denies("portal.agency.gov") {
		t.Fatal("a built guardrails must see the policy change")
	}
}

func TestNamePolicy_RefreshesWhenStale(t *testing.T) {
	now := time.Now()
	p := NewNamePolicy()
	p.SetClock(func() time.Time { return now })
	done := make(chan struct{}, 1)
	p.OnStale(time.Second, func() {
		p.Set(NameSnapshot{GovernmentRuleOff: true})
		done <- struct{}{}
	})
	_ = p.Snapshot() // fresh: no refresh
	now = now.Add(2 * time.Second)
	_ = p.Snapshot()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a stale snapshot must trigger a refresh")
	}
	if !p.Snapshot().GovernmentRuleOff {
		t.Fatal("refresh result not applied")
	}
}

// An organization's own verified domain lifts the government rule for that
// domain and its subdomains, for that organization only (research note 549
// S25), and the policy names the domain that did so (for the audit). A
// platform owner's exception covering the name comes first.
func TestNamePolicy_VerifiedDomainLiftsTheGovernmentRule(t *testing.T) {
	now := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	a, b := shared.NewID(), shared.NewID()
	verified := NameException{TenantID: a, Name: "agency.gov.xx", Subdomains: true, ExpiresAt: now.Add(time.Hour), VerifiedDomain: true}
	granted := NameException{TenantID: a, Name: "portal.other.gov.xx", ExpiresAt: now.Add(time.Hour)}
	p := testPolicy(t, now, verified, granted)
	g := DefaultGuardrails().WithNamePolicy(p)

	for _, c := range []struct {
		g       Guardrails
		pattern string
		want    error
	}{
		{g.For(a), "agency.gov.xx", nil},
		{g.For(a), "*.agency.gov.xx", nil},
		{g.For(a), "www.agency.gov.xx", nil},
		{g.For(b), "www.agency.gov.xx", ErrGovernmentName},
		{g.For(a), "agencyx.gov.xx", ErrGovernmentName},
		{g.For(a), "gov.xx", ErrGovernmentName},
	} {
		if err := c.g.CheckPattern(TargetTypeDomain, c.pattern); !errors.Is(err, c.want) {
			t.Errorf("CheckPattern(%q) tenant=%v = %v, want %v", c.pattern, c.g.tenant, err, c.want)
		}
	}

	if d, ok := p.GovernmentLiftedByDomain(a, "*.agency.gov.xx"); !ok || d != "agency.gov.xx" {
		t.Fatalf("lifted by = %q %v, want agency.gov.xx", d, ok)
	}
	if _, ok := p.GovernmentLiftedByDomain(b, "www.agency.gov.xx"); ok {
		t.Fatal("another organization's verified domain lifted the rule")
	}
	if _, ok := p.GovernmentLiftedByDomain(a, "portal.other.gov.xx"); ok {
		t.Fatal("a platform exception was reported as a verified domain")
	}
	if _, ok := p.GovernmentLiftedByDomain(a, "shop.example.com"); ok {
		t.Fatal("a name outside the rule was reported as lifted")
	}
	// A lapsed proof (the refresh no longer lists it) lifts nothing.
	p.SetClock(func() time.Time { return now.Add(2 * time.Hour) })
	if err := g.For(a).CheckPattern(TargetTypeDomain, "www.agency.gov.xx"); !errors.Is(err, ErrGovernmentName) {
		t.Fatalf("expired verified domain: %v", err)
	}
}

func TestGovernmentDomainSQLPattern_CoversTheRule(t *testing.T) {
	re := regexp.MustCompile(GovernmentDomainSQLPattern())
	for _, d := range []string{"agency.gov", "a.mil", "x.gov.xx", "x.gouv.fr", "x.gob.es", "x.go.jp", "x.govt.nz", "x.gc.ca", "x.bund.de", "x.admin.ch", "x.europa.eu", "x.gv.at"} {
		if !re.MatchString(d) || !GovernmentName(d) {
			t.Errorf("%s: pattern %v, rule %v; both must cover it", d, re.MatchString(d), GovernmentName(d))
		}
	}
	for _, d := range []string{"example.com", "government.example.org", "gov.example.com"} {
		if re.MatchString(d) {
			t.Errorf("%s matched the government pattern", d)
		}
	}
}
