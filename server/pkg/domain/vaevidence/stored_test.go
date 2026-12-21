package vaevidence

import (
	"testing"
	"time"
)

func TestStoredFindingWithKey(t *testing.T) {
	seen := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	s := StoredFinding{ID: "f", HasKey: true, LastSeen: seen.Add(time.Hour), Key: Key{
		Identity: Identity{IP: "198.51.100.1", HostUUID: "h"}, PluginID: "1", Port: 22, Proto: "tcp", SourceLastSeen: seen,
	}, OtherPluginType: "remote", OtherPluginMod: seen}
	f := s.Finding()
	if !f.IdentityKnown || f.Identity.HostUUID != "h" || f.Port != 22 || !f.LastSeen.Equal(seen) {
		t.Fatalf("got %+v", f)
	}
	if f.PluginType != "remote" || !f.PluginModDate.Equal(seen) {
		t.Fatalf("plugin facts of another finding must fill the gaps: %+v", f)
	}
}

func TestStoredFindingLegacy(t *testing.T) {
	cases := []struct {
		name, assetName, assetType string
		ip, fqdn                   string
		port                       int
		proto                      string
	}{
		{"address", "198.51.100.7", "ip_address", "198.51.100.7", "", 0, ""},
		{"service on an address", "198.51.100.7:445/tcp", "service", "198.51.100.7", "", 445, "tcp"},
		{"service on IPv6", "[2001:db8::1]:161/udp", "service", "2001:db8::1", "", 161, "udp"},
		{"host name", "srv.example.com", "host", "", "srv.example.com", 0, ""},
		{"service on a host name", "srv.example.com:443/tcp", "service", "", "srv.example.com", 443, "tcp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := StoredFinding{ID: "f", RuleID: "123", AssetName: tc.assetName, AssetType: tc.assetType, AssetRepo: "4"}.Finding()
			if f.IdentityKnown || f.Identity.IP != tc.ip || f.Identity.FQDN != tc.fqdn || f.Port != tc.port || f.Proto != tc.proto ||
				f.PluginID != "123" || f.Identity.Repository != "4" {
				t.Fatalf("got %+v", f)
			}
		})
	}
}
