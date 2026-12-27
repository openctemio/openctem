package handler

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/exposure"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The API answers (list, item list and detail share one mapping) name public
// addresses only, for a row an earlier release wrote.
func TestExposureResponse_NamesPublicAddressesOnly(t *testing.T) {
	now := time.Now()
	e := exposure.Reconstitute(shared.NewID(), shared.NewID(), nil, exposure.EventTypeSubdomainTakeover, exposure.SeverityHigh, exposure.StateActive,
		"Subdomain takeover: a.example.com", "a.example.com was dangling (pointing at x) and now answers from 10.1.2.3, 203.0.113.9, which is not the organization's.",
		map[string]any{"domain": "a.example.com", "ip_addresses": []any{"10.1.2.3", "203.0.113.9"}}, "fp", "easm_dns", now, now, nil, nil, "", now, now)
	b, err := json.Marshal(toExposureResponse(e))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "10.1.2.3") || strings.Count(string(b), "203.0.113.9") != 2 {
		t.Fatalf("%s", b)
	}
}
