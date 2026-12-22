package vaevidence

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// StoredFinding is one open finding as the store holds it: its recorded key
// when there is one, else what its asset says (a finding sighted before keys
// were recorded).
type StoredFinding struct {
	ID       string
	HasKey   bool
	Key      Key
	RuleID   string
	LastSeen time.Time
	// The finding's asset: name, type and the repository its source named.
	AssetName string
	AssetType string
	AssetRepo string
	// Check facts recorded on another finding of the same check: a finding
	// without its own learns them there.
	OtherPluginType   string
	OtherPluginFamily string
	OtherPluginMod    time.Time
}

// Finding builds what Verify needs. A recorded key gives the machine as it
// was at the sighting (IdentityKnown). Without one the machine is derived
// from the asset name (an address, a host name, or a service
// "host:port/proto"), and IdentityKnown is false: Verify then never ties it
// to a check that carries a host id or MAC.
func (s StoredFinding) Finding() Finding {
	f := Finding{ID: s.ID, LastSeen: s.LastSeen}
	if s.HasKey {
		k := s.Key
		f.Identity, f.IdentityKnown = k.Identity, true
		f.PluginID, f.Port, f.Proto = k.PluginID, k.Port, k.Proto
		f.PluginType, f.PluginFamily, f.PluginModDate = k.PluginType, k.PluginFamily, k.PluginModDate
		if !k.SourceLastSeen.IsZero() {
			f.LastSeen = k.SourceLastSeen
		}
	} else {
		f.PluginID = strings.TrimSpace(s.RuleID)
		f.Identity.Repository = s.AssetRepo
		host := s.AssetName
		if s.AssetType == "service" {
			host, f.Port, f.Proto = splitService(s.AssetName)
		}
		host = strings.ToLower(strings.TrimSpace(host))
		if a, err := netip.ParseAddr(host); err == nil {
			f.Identity.IP = a.Unmap().String()
		} else if host != "" {
			f.Identity.FQDN = host
		}
	}
	if f.PluginID == "" {
		f.PluginID = strings.TrimSpace(s.RuleID)
	}
	if f.PluginType == "" {
		f.PluginType = s.OtherPluginType
	}
	if f.PluginFamily == "" {
		f.PluginFamily = s.OtherPluginFamily
	}
	if f.PluginModDate.IsZero() {
		f.PluginModDate = s.OtherPluginMod
	}
	return f
}

// splitService splits "host:port/proto" (an IPv6 host in brackets).
func splitService(v string) (host string, port int, proto string) {
	v = strings.TrimSpace(v)
	slash := strings.LastIndexByte(v, '/')
	if slash < 0 {
		return v, 0, ""
	}
	proto = strings.ToLower(v[slash+1:])
	hp := v[:slash]
	colon := strings.LastIndexByte(hp, ':')
	if colon < 0 {
		return hp, 0, ""
	}
	p, err := strconv.Atoi(hp[colon+1:])
	if err != nil || p < 1 || p > 65535 {
		return hp, 0, ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(hp[:colon], "["), "]"), p, proto
}
