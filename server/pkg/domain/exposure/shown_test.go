package exposure

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

var privateSamples = []string{"10.1.2.3", "172.16.4.9", "192.168.1.53", "100.64.0.7", "169.254.169.254", "127.0.0.1", "0.0.0.0", "224.0.0.1", "240.0.0.1",
	"fd00::7", "fe80::1", "::1", "::", "ff02::1", "::ffff:10.0.0.1"}

func TestPublicAddresses(t *testing.T) {
	public := []string{"203.0.113.9", "192.0.1.1", "172.32.0.1", "2606:4700::1111", "::ffff:203.0.113.9"}
	if got := PublicAddresses(append(slices.Clone(privateSamples), public...)); !slices.Equal(got, public) {
		t.Errorf("got %v, want %v", got, public)
	}
	if got := PublicAddresses([]string{"host.lan", "999.1.1.1", "10.0.0.0/8", ""}); len(got) != 0 {
		t.Errorf("no address, but named: %v", got)
	}
	for want, addrs := range map[string][]string{
		"203.0.113.9, 2606:4700::1111":      {"203.0.113.9", "2606:4700::1111"},
		"a private address":                 {"10.0.0.1", "fd00::7"},
		"203.0.113.9 and a private address": {"10.0.0.1", "203.0.113.9"},
	} {
		if got := AddressText(addrs); got != want {
			t.Errorf("AddressText(%v) = %q, want %q", addrs, got, want)
		}
	}
}

// storedTakeover is a row as an earlier release wrote it.
func storedTakeover(source string, typ EventType, addrs []any, says string) *ExposureEvent {
	now := time.Now()
	return Reconstitute(shared.NewID(), shared.NewID(), nil, typ, SeverityHigh, StateActive, "Subdomain takeover: a.example.com",
		"a.example.com was dangling (pointing at old.example.net) and now answers from "+says+", which is not the organization's. Check it.",
		map[string]any{"domain": "a.example.com", "ip_addresses": addrs}, "fp", source, now, now, nil, nil, "", now, now)
}

// Whoever reads an exposure gets public addresses; the stored values stay for
// saving the row.
func TestExposureNamesPublicAddressesOnly(t *testing.T) {
	var addrs []any
	for _, a := range append(slices.Clone(privateSamples), "203.0.113.9") {
		addrs = append(addrs, a)
	}
	e := storedTakeover("easm_dns", EventTypeSubdomainTakeover, addrs, strings.Join(append(slices.Clone(privateSamples), "203.0.113.9"), ", "))
	one, _ := e.GetDetail("ip_addresses")
	for what, text := range map[string]string{"details": fmt.Sprint(e.Details()), "one detail": fmt.Sprint(one), "description": e.Description()} {
		if !strings.Contains(text, "203.0.113.9") {
			t.Errorf("%s: the public address is gone: %s", what, text)
		}
		for _, a := range privateSamples {
			if slices.Contains(strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" ,[]", r) }), a) {
				t.Errorf("%s names %s: %s", what, a, text)
			}
		}
	}
	if want := "now answers from 203.0.113.9 and a private address, which"; !strings.Contains(e.Description(), want) {
		t.Errorf("description %q, want %q in it", e.Description(), want)
	}
	if got := e.StoredDetails()["ip_addresses"].([]any); len(got) != len(addrs) || !strings.Contains(e.StoredDescription(), "10.1.2.3") {
		t.Errorf("the stored values changed: %v %q", got, e.StoredDescription())
	}
	if e.Fingerprint() != "fp" {
		t.Errorf("fingerprint %s", e.Fingerprint())
	}
}

// Other text and other exposures are as they were written.
func TestExposureKeepsOtherText(t *testing.T) {
	byName := storedTakeover("easm_dns", EventTypeSubdomainTakeover, []any{"10.0.0.1"}, "cafe.be")
	if !strings.Contains(byName.Description(), "now answers from cafe.be, which") {
		t.Errorf("a name was taken for an address: %q", byName.Description())
	}
	for _, e := range []*ExposureEvent{
		storedTakeover("sensor", EventTypeSubdomainTakeover, []any{"10.0.0.1"}, "10.0.0.1"),
		storedTakeover("easm_dns", EventTypePortOpen, []any{"10.0.0.1"}, "10.0.0.1"),
	} {
		if !strings.Contains(e.Description(), "10.0.0.1") || len(e.Details()["ip_addresses"].([]any)) != 1 {
			t.Errorf("%s %s changed: %q %v", e.Source(), e.EventType(), e.Description(), e.Details())
		}
	}
	none := storedTakeover("easm_dns", EventTypeSubdomainTakeover, nil, "new.example.net")
	if none.Details()["domain"] != "a.example.com" || !strings.Contains(none.Description(), "new.example.net") {
		t.Errorf("%v %q", none.Details(), none.Description())
	}
}
