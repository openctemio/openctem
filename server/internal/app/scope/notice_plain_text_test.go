package scope

import (
	"strings"
	"testing"
	"time"

	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/notifymsg"
)

// Scope notices say target types, tiers, counts and times in plain words:
// never "ip_address", "t2", "approval(s)" or an RFC 3339 time.
func TestScopeNoticeText_PlainWords(t *testing.T) {
	tenant := shared.NewID()
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	until := now.Add(30 * 24 * time.Hour)
	ip, err := scopedom.NewEntry(tenant, scopedom.TargetTypeIPAddress, "192.0.2.10", "", "", scopedom.EntryOptions{
		Reason: "quarterly review", MaxTier: scopedom.TierIntrusive, ExpiresAt: &until, ApprovalsRequired: 1, Now: now,
	})
	if err != nil {
		t.Fatalf("entry: %v", err)
	}
	cloud, err := scopedom.NewEntry(tenant, scopedom.TargetTypeCloudAccount, "AWS:123456789012", "", "", scopedom.EntryOptions{
		Reason: "audit", MaxTier: scopedom.TierActive, Now: now,
	})
	if err != nil {
		t.Fatalf("entry: %v", err)
	}

	many := make([]*scopedom.Target, 0, 1500)
	for range 1500 {
		many = append(many, ip)
	}
	texts := map[string]string{
		"entry":        entryText(ip),
		"request":      requestBody(ip),
		"bulk title":   bulkTitle(1500),
		"bulk body":    bulkBody([]*scopedom.Target{ip, cloud}),
		"bulk overrun": bulkBody(many),
	}
	for name, s := range texts {
		if p := notifymsg.RawTextProblems(strings.ReplaceAll(s, "192.0.2.10", "an address")); len(p) != 0 {
			t.Errorf("%s: raw codes %q in %q", name, p, s)
		}
	}
	if want := "IP address 192.0.2.10 (until 5 Jan 2027 10:00 UTC, up to intrusive probes)"; texts["entry"] != want {
		t.Errorf("entry text = %q, want %q", texts["entry"], want)
	}
	if !strings.Contains(texts["request"], "needs 1 more approval.") {
		t.Errorf("request body = %q", texts["request"])
	}
	if texts["bulk title"] != "1,500 scope entries added" {
		t.Errorf("bulk title = %q", texts["bulk title"])
	}
	if !strings.Contains(texts["bulk body"], "cloud account AWS:123456789012") {
		t.Errorf("bulk body = %q", texts["bulk body"])
	}
	if !strings.Contains(texts["bulk overrun"], "and 1,490 more") {
		t.Errorf("bulk overrun = %q", texts["bulk overrun"])
	}
}

// Every target type, tier and testing mode has a plain-word label.
func TestScopeLabels_CoverEveryCode(t *testing.T) {
	for _, tt := range []scopedom.TargetType{
		scopedom.TargetTypeDomain, scopedom.TargetTypeSubdomain, scopedom.TargetTypeIPAddress, scopedom.TargetTypeIPRange,
		scopedom.TargetTypeCIDR, scopedom.TargetTypeURL, scopedom.TargetTypeAPI, scopedom.TargetTypeWebsite,
		scopedom.TargetTypeRepository, scopedom.TargetTypeProject, scopedom.TargetTypeCloudAccount,
		scopedom.TargetTypeCloudResource, scopedom.TargetTypeContainer, scopedom.TargetTypeHost,
		scopedom.TargetTypeDatabase, scopedom.TargetTypeNetwork, scopedom.TargetTypeCertificate,
		scopedom.TargetTypeMobileApp, scopedom.TargetTypeEmailDomain,
	} {
		if l := tt.Label(); l == "entry" || len(notifymsg.RawTextProblems(l)) != 0 {
			t.Errorf("%s: label %q", tt, l)
		}
	}
	for _, tier := range []scopedom.Tier{scopedom.TierPassive, scopedom.TierActive, scopedom.TierIntrusive} {
		if l := tier.Label(); l == "unknown" {
			t.Errorf("%s: no label", tier)
		}
	}
	for _, m := range []scopedom.Testing{scopedom.TestingBlocked, scopedom.TestingReadOnly, scopedom.TestingAllowed} {
		if l := m.Label(); l == "unknown" || strings.Contains(l, "_") {
			t.Errorf("%s: label %q", m, l)
		}
	}
}
