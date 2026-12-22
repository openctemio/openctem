package ingest

import (
	"testing"
	"time"

	"github.com/openctemio/ctis/v2"
)

// The stored registration is the registry's last answer, with the date that
// answer gave (docs/specs/easm-domain-expiry.md).
func TestRegistrationAnswerCarriesItsOwnDate(t *testing.T) {
	date := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	whois := map[string]string{"rdap_server": "https://rdap.example/"}
	got, _ := buildDomainProperties(&ctis.DomainTechnical{ExpiresAt: &date, WHOIS: whois})["whois"].(map[string]string)
	if got["expires_at"] != "2027-03-01T00:00:00Z" {
		t.Fatalf("whois = %v", got)
	}
	if _, touched := whois["expires_at"]; touched {
		t.Fatal("the report was changed")
	}
	// A date from another source is not a registry's answer.
	got, _ = buildDomainProperties(&ctis.DomainTechnical{ExpiresAt: &date, WHOIS: map[string]string{"org": "Example Inc"}})["whois"].(map[string]string)
	if _, ok := got["expires_at"]; ok {
		t.Fatalf("whois = %v", got)
	}
}

func TestRegistrationAnswerReplacesTheOneBefore(t *testing.T) {
	stored := map[string]any{
		"expires_at": "2026-03-01T00:00:00Z",
		"whois":      map[string]any{"rdap_status": "not_registered", "status": `["redemption period"]`, "expires_at": "2026-03-01T00:00:00Z"},
	}
	date := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	merged := mergePropertiesDeep(stored, buildDomainProperties(&ctis.DomainTechnical{
		ExpiresAt: &date, WHOIS: map[string]string{"rdap_server": "https://rdap.example/", "status": `["active"]`},
	}))
	whois, _ := merged["whois"].(map[string]string)
	if whois["status"] != `["active"]` || whois["rdap_status"] != "" || whois["expires_at"] != "2027-03-01T00:00:00Z" {
		t.Fatalf("whois = %v", merged["whois"])
	}
	// An answer without a date keeps the known date, not as the registry's.
	merged = mergePropertiesDeep(stored, buildDomainProperties(&ctis.DomainTechnical{WHOIS: map[string]string{"rdap_status": "registry_has_no_rdap"}}))
	whois, _ = merged["whois"].(map[string]string)
	if merged["expires_at"] != "2026-03-01T00:00:00Z" || whois["expires_at"] != "" {
		t.Fatalf("merged = %v", merged)
	}
}
