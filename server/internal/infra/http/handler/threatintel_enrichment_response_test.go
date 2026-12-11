package handler

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/threatintel"
)

// The lookup answer carries the EPSS and KEV records themselves and the time it
// was read, next to the flat headline figures: a client that reads only the
// flat fields and one that reads the detail see the same CVE.
func TestToEnrichmentResponse_CarriesTheDetailRecords(t *testing.T) {
	cve := "CVE-2099-20084"
	day := time.Date(2026, 2, 19, 0, 0, 0, 0, time.UTC)
	e := threatintel.NewThreatIntelEnrichment(cve)
	score := threatintel.NewEPSSScore(cve, 0.484, 97.2, "v2025.03.14", day)
	kev := threatintel.NewKEVEntry(cve, "Example Vendor", "Example Product", "RCE", "d", day, day.AddDate(0, 0, 21), "Unknown", "n", nil)
	e.WithEPSS(score.Score(), score.Percentile()).WithKEV("2026-02-19", "2026-03-12", "Unknown")
	e.EPSS, e.KEV = score, kev

	b, err := json.Marshal(toEnrichmentResponse(e))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m["in_kev"] != true || m["epss_score"] != 0.484 {
		t.Fatalf("flat fields: %s", b)
	}
	kevObj, _ := m["kev"].(map[string]any)
	epssObj, _ := m["epss"].(map[string]any)
	if kevObj["vendor_project"] != "Example Vendor" || kevObj["date_added"] != "2026-02-19" {
		t.Fatalf("kev detail: %s", b)
	}
	if epssObj["model_version"] != "v2025.03.14" || epssObj["score"] != 0.484 {
		t.Fatalf("epss detail: %s", b)
	}
	if _, err := time.Parse(time.RFC3339, m["enriched_at"].(string)); err != nil {
		t.Fatalf("enriched_at: %v", err)
	}

	// A CVE the feeds do not know has no detail objects.
	b, _ = json.Marshal(toEnrichmentResponse(threatintel.NewThreatIntelEnrichment("CVE-2099-1")))
	m = map[string]any{}
	_ = json.Unmarshal(b, &m)
	if _, has := m["kev"]; has {
		t.Fatalf("kev present for an unknown CVE: %s", b)
	}
}
