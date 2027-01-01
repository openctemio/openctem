package server

// check_scope and POST /api/v1/scope/check give the same answer about what
// the organization took out of scope (docs/specs/verify-a-finding.md, R3).

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

func TestCheckScopeAnswersLikeTheScanGate(t *testing.T) {
	r := newMCPRequestRig(t)
	p := r.person(r.tenantA, r.slugA, "admin", mcpoauth.ScopeScopeRead)
	tenant, other := r.tenantA.String(), r.tenantB.String()
	base := "cs-" + r.uid()[24:] + ".example.com"

	entry := func(kind, pattern string) {
		r.exec(`INSERT INTO scope_targets (id, tenant_id, target_type, pattern, max_tier) VALUES ($1, $2, $3, $4, 2)`,
			r.uid(), tenant, kind, pattern)
	}
	exclude := func(org, kind, pattern, status, expires string) {
		r.exec(`INSERT INTO scope_exclusions (id, tenant_id, exclusion_type, pattern, reason, status, approved_by, approved_at, expires_at, created_by)
			VALUES ($1, $2, $3, $4, 'private-note-of-the-exclusion', $5, 'a', now(), `+expires+`, 'c')`, r.uid(), org, kind, pattern, status)
	}
	asset := func(name, typ, properties string) string {
		id := r.uid()
		r.exec(`INSERT INTO assets (id, tenant_id, name, asset_type, exposure, criticality, properties)
			VALUES ($1, $2, $3, $4, 'public', 'high', $5::jsonb)`, id, tenant, name, typ, properties)
		return id
	}

	entry("domain", "*."+base)
	entry("cidr", "45.33.32.0/24")
	entry("cidr", "45.33.33.0/24")
	exclude(tenant, "domain", "pay."+base, "active", "NULL")
	exclude(tenant, "ip_address", "45.33.32.7", "active", "NULL")
	exclude(tenant, "cidr", "45.33.33.0/28", "active", "NULL")
	exclude(tenant, "domain", "lapsed."+base, "active", "now() - interval '1 day'")
	exclude(tenant, "domain", "off."+base, "inactive", "NULL")
	exclude(other, "domain", "theirs."+base, "active", "NULL")
	exclude(tenant, "domain", "before."+base, "active", "NULL")
	asset("now."+base, "subdomain", `{"hostname": "before.`+base+`"}`)
	rejected := asset("notours."+base, "subdomain", `{}`)
	r.exec(`INSERT INTO asset_attributions (asset_id, tenant_id, state, confidence) VALUES ($1, $2, 'rejected', 0)`, rejected, tenant)

	// Each ask is a connection of its own: the rate limit is per connection.
	ask := func(target, intensity string) toolAnswer {
		app := &oauthApp{r: r, person: p, access: r.connect(r.tenantA, p.id, mcpoauth.ScopeScopeRead)}
		return app.tool("check_scope", map[string]any{"target": target, "intensity": intensity})
	}
	gate := func(token, target string, tier int) (bool, string) {
		code, body := r.call(token, http.MethodPost, "/api/v1/scope/check", map[string]any{"targets": []string{target}, "tier": tier})
		var out struct {
			Results []struct {
				Allowed bool   `json:"allowed"`
				Code    string `json:"code"`
			} `json:"results"`
		}
		if err := json.Unmarshal([]byte(body), &out); code != http.StatusOK || err != nil || len(out.Results) != 1 {
			t.Fatalf("scope check %s: %d %.400s", target, code, body)
		}
		return out.Results[0].Allowed, out.Results[0].Code
	}

	undecided := "nobody-" + base
	for _, c := range []struct {
		name, target, decision, reason string
	}{
		{"excluded under a wildcard", "pay." + base, "refused", "excluded"},
		{"as a URL", "https://pay." + base + "/cart?x=1", "refused", "excluded"},
		{"with a port", "pay." + base + ":8443", "refused", "excluded"},
		{"in upper case", strings.ToUpper("pay." + base), "refused", "excluded"},
		// The gate takes no trailing dot at all, excluded or not.
		{"with a trailing dot", "pay." + base + ".", "refused", "invalid_target"},
		{"an address", "45.33.32.7", "refused", "excluded"},
		{"an address in an excluded range", "45.33.33.5", "refused", "excluded"},
		{"a range holding an excluded address", "45.33.32.0/28", "refused", "excluded"},
		{"another name of an excluded asset", "now." + base, "refused", "excluded"},
		{"rejected as not ours", "notours." + base, "refused", "rejected"},
		{"in scope", "shop." + base, "allowed", ""},
		{"an exclusion that lapsed", "lapsed." + base, "allowed", ""},
		{"an exclusion switched off", "off." + base, "allowed", ""},
		{"excluded by another organization", "theirs." + base, "allowed", ""},
		{"an address in scope", "45.33.32.9", "allowed", ""},
		{"undecided", undecided, "refused", "not_decided"},
	} {
		// A person of its own: the scope check is rate limited per user.
		asker := r.person(r.tenantA, r.slugA, "admin")
		for tier, intensity := range []string{"passive", "active", "intrusive"} {
			got := ask(c.target, intensity)
			reasons, _ := json.Marshal(got.fields["reasons"])
			if got.str("decision") != c.decision || (c.reason != "" && string(reasons) != `["`+c.reason+`"]`) {
				t.Errorf("%s, %s: %.400s, want %s %s", c.name, intensity, got.text, c.decision, c.reason)
			}
			for _, secret := range []string{"private-note-of-the-exclusion", "45.33.33.0/28", "before." + base} {
				if strings.Contains(got.text, secret) {
					t.Errorf("%s, %s: the answer carries %q", c.name, intensity, secret)
				}
			}
			allowed, code := gate(asker.web, c.target, tier)
			if c.reason != "not_decided" && allowed != (got.str("decision") == "allowed") {
				t.Errorf("%s, %s: the scan gate says %v %s, check_scope %s", c.name, intensity, allowed, code, got.str("decision"))
			}
		}
	}

	// The audit row of a refusal says nothing about the exclusion either.
	if n := r.value(`SELECT count(*)::text FROM audit_logs WHERE tenant_id = $1
		AND (metadata::text ILIKE '%private-note-of-the-exclusion%' OR metadata::text ILIKE '%45.33.33.0/28%')`, tenant); n != "0" {
		t.Errorf("%s audit rows carry the exclusion", n)
	}
}
