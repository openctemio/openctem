package scope

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func urlService(t *testing.T, patterns ...string) (*Service, shared.ID) {
	t.Helper()
	tenant := shared.NewID()
	repo := &fakeExclusionRepo{}
	for _, p := range patterns {
		e, err := scopedom.NewExclusion(tenant, scopedom.ExclusionTypeURL, p, "test", nil, "requester")
		if err != nil {
			t.Fatal(err)
		}
		if err := e.Approve("approver"); err != nil {
			t.Fatal(err)
		}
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
