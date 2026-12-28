package scope

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func urlService(t *testing.T, patterns ...string) (*Service, shared.ID) {
	t.Helper()
	tenant := shared.NewID()
	repo := &fakeExclusionRepo{}
	for _, p := range patterns {
		// As stored: older entries may have a "*" in the host.
		now := time.Now()
		e := scopedom.ReconstituteExclusion(shared.NewID(), tenant, scopedom.ExclusionTypeURL, p, "test", scopedom.StatusActive, nil, "approver", &now, "requester", now, now)
		repo.active = append(repo.active, e)
	}
	return newFilterService(repo), tenant
}

// Path discovery keeps to the site it is given; every other web tool is not
// given a host of which a site is excluded.
func TestWebTargets_PerTool(t *testing.T) {
	targets := []string{"http://app.example.com", "app.example.com", "https://app.example.com:8443", "https://[2001:db8::7]", "https://other.example.com", "203.0.113.0/28"}
	s, tenant := urlService(t, "https://app.example.com", "https://[2001:db8::7]:8443/*")
	for tool, want := range map[string][]string{
		"webguess": {"http://app.example.com", "http://app.example.com", "https://app.example.com:8443", "https://[2001:db8::7]", "https://other.example.com", "203.0.113.0/28"},
		"httpx":    {"https://other.example.com", "203.0.113.0/28"},
		"katana":   {"https://other.example.com", "203.0.113.0/28"},
		"nuclei":   {"https://other.example.com", "203.0.113.0/28"},
		"webshot":  {"https://other.example.com", "203.0.113.0/28"},
		"zap":      {"https://other.example.com", "203.0.113.0/28"},
		"":         {"https://other.example.com", "203.0.113.0/28"},
	} {
		wt, err := s.WebTargets(context.Background(), tenant, tool, targets)
		if err != nil || !slices.Equal(wt.Targets, want) {
			t.Errorf("%q gets %q (%v), want %q", tool, wt.Targets, err, want)
		}
	}
}

func TestWebTargets_WildcardHostAndNoPartialExclusion(t *testing.T) {
	s, tenant := urlService(t, "*://*.apps.example.com:8443/*", "https://plain.example.com/admin")
	wt, err := s.WebTargets(context.Background(), tenant, "nuclei",
		[]string{"https://a.apps.example.com", "apps.example.com", "https://plain.example.com", "https://xapps.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"https://plain.example.com", "https://xapps.example.com"}; !slices.Equal(wt.Targets, want) {
		t.Errorf("targets %q, want %q", wt.Targets, want)
	}
	if !slices.Equal(wt.PathHosts, []string{"https://plain.example.com"}) {
		t.Errorf("hosts with an excluded path %q", wt.PathHosts)
	}
}

// The HTTP probe asks for the start page, the icon and the path it was given: a
// pattern that covers none of them keeps the host, as an excluded path does. A
// tool that sends other requests cannot keep to such a pattern.
func TestWebTargets_ProbeAndPatternWithoutFixedStart(t *testing.T) {
	const site, other = "https://app.example.com", "https://other.example.com"
	for _, c := range []struct {
		pattern, tool, target string
		kept                  bool
	}{
		{site + "/*.pdf", "httpx", site, true},
		{site + "/*.pdf", "httpx", "app.example.com", true},
		{site + "/*/private", "httpx", site, true},
		{site + "/*.pdf", "httpx", "http://app.example.com/files/a.pdf", false},
		{site + "/*.pdf", "httpx", site + "/%zz", false},
		{site + "/*.pdf", "katana", site, false},
		{site + "/*.pdf", "nuclei", site, false},
		{site + "/*.pdf", "webshot", site, false},
		{site + "/*.pdf", "own-probe", site, false},
		{site + "/*", "httpx", site, false},
		{site + "/*.ico", "httpx", site, false},
		{site + "/*%zz", "httpx", site, false},
	} {
		s, tenant := urlService(t, c.pattern)
		wt, err := s.WebTargets(context.Background(), tenant, c.tool, []string{c.target, other})
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(wt.Targets, c.target) != c.kept || !slices.Contains(wt.Targets, other) {
			t.Errorf("%s, %s on %s: targets %q", c.pattern, c.tool, c.target, wt.Targets)
		}
		if c.kept != slices.Equal(wt.PathHosts, []string{c.target}) {
			t.Errorf("%s, %s on %s: hosts with an excluded path %q", c.pattern, c.tool, c.target, wt.PathHosts)
		}
		held, err := s.CheckSiteJob(context.Background(), tenant, c.tool, []string{c.target})
		if held != c.kept || (err == nil) != c.kept {
			t.Errorf("%s, job of %s on %s: held %v, %v", c.pattern, c.tool, c.target, held, err)
		}
	}
}

// Scans never give a web tool a range. A job that does is refused when an
// exclusion names a site or a path on one of its addresses.
func TestSiteJob_RangeWithAnExcludedAddress(t *testing.T) {
	for _, pattern := range []string{"https://203.0.113.7", "https://203.0.113.7/admin", "http://203.0.113.7:8080/*.pdf"} {
		s, tenant := urlService(t, pattern)
		for target, ok := range map[string]bool{"203.0.113.0/28": false, "203.0.113.1-203.0.113.9": false, "203.0.113.16/28": true} {
			_, err := s.CheckSiteJob(context.Background(), tenant, "httpx", []string{target})
			_, webErr := s.BuildWebScope(context.Background(), tenant, []string{target})
			_, discErr := s.BuildDiscoveryWebScope(context.Background(), tenant, []string{target}, 0)
			if (err == nil) != ok || (webErr == nil) != ok || (discErr == nil) != ok {
				t.Errorf("%s, %s: %v, %v, %v", pattern, target, err, webErr, discErr)
			}
			if err != nil && strings.Contains(err.Error(), "203.0.113.7") {
				t.Errorf("the refusal names the exclusion: %v", err)
			}
		}
	}
	s, tenant := urlService(t, "https://203.0.113.7")
	if _, err := s.CheckSiteJob(context.Background(), tenant, "httpx", []string{"203.0.113.7/32"}); err == nil {
		t.Error("the excluded address written as a range of one is accepted")
	}
}

// The structured reason names the exclusion for a reader who may see it; the
// text and a refusal do not.
func TestWebTargets_OtherSiteReason(t *testing.T) {
	s, tenant := urlService(t, "https://app.example.com:9443")
	wt, err := s.WebTargets(context.Background(), tenant, "httpx", []string{"http://app.example.com"})
	if err != nil || len(wt.LeftOut) != 1 {
		t.Fatalf("%+v (%v)", wt, err)
	}
	ref := wt.LeftOut[0].Rule
	if !ref.OtherSite || ref.ID == "" || ref.Pattern != "https://app.example.com:9443" {
		t.Errorf("rule %+v", ref)
	}
	if got := ref.WithoutNames(); got.ID+got.Pattern != "" || !got.OtherSite {
		t.Errorf("without names %+v", got)
	}
	refusal, _ := json.Marshal(scopedom.NewRefusal("http://app.example.com", scopedom.RefusalExcluded, &ref, 0))
	if strings.Contains(string(refusal), "9443") || strings.Contains(string(refusal), ref.ID) || !strings.Contains(string(refusal), "part of its host is excluded") {
		t.Errorf("refusal %s", refusal)
	}
}

func TestWholeSiteHost(t *testing.T) {
	for pattern, want := range map[string]string{
		"https://App.example.com":       "domain app.example.com",
		"*://*.example.com:8443/*":      "domain *.example.com",
		"https://app.example.com/*.pdf": "domain app.example.com",
		"https://203.0.113.7":           "ip_address 203.0.113.7",
		"https://app.example.com/admin": "",
		"https://app*.example.com":      "",
		"not a url":                     "",
	} {
		got := ""
		if typ, host, ok := scopedom.WholeSiteHost(pattern); ok {
			got = string(typ) + " " + host
		}
		if got != want {
			t.Errorf("%s: %q, want %q", pattern, got, want)
		}
	}
}
