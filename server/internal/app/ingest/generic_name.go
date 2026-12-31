package ingest

// Hosts whose name many machines share ("localhost", "ubuntu"). Spec:
// docs/specs/generic-host-names.md.

import (
	"net/netip"
	"slices"

	"github.com/openctemio/ctis/v2"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// genericNameAt returns the name a reported host with a generic name is
// stored under when it is not the machine that has the plain name, "" when
// the name is not generic or the host has no address that identifies it.
func (p *AssetProcessor) genericNameAt(ca *ctis.Asset, coreType asset.AssetType, name string) string {
	if p.correlator == nil || coreType != asset.AssetTypeHost || !asset.IsGenericHostName(name) {
		return ""
	}
	ips := identifyingIPs(ExtractAllIPs(p.buildPropertiesFromCTIS(ca), name))
	if len(ips) == 0 {
		return ""
	}
	lowest := slices.MinFunc(ips, func(x, y string) int {
		a, _ := netip.ParseAddr(x)
		b, _ := netip.ParseAddr(y)
		return a.Compare(b)
	})
	return asset.GenericHostNameAt(name, lowest)
}

// sameGenericHost reports whether the asset with the plain generic name is
// the reported machine: they have an address in common and no identifier
// that differs.
func (p *AssetProcessor) sameGenericHost(idx *batchIdentity, i int, named *asset.Asset, ca *ctis.Asset) bool {
	if idx != nil && idx.vetoed(named, idx.incoming[i], len(asset.AllIdentifierKinds())) {
		return false
	}
	known := asset.IPAddresses(named.Properties())
	return slices.ContainsFunc(identifyingIPs(ExtractAllIPs(p.buildPropertiesFromCTIS(ca), "")), func(ip string) bool {
		return slices.Contains(known, ip)
	})
}

// landedOn returns the stored asset a reported one landed on: by its
// reference in the report, else by its name. A generic name says nothing
// about which machine it was.
func landedOn(ca *ctis.Asset, existingMap map[string]*asset.Asset, assetMap map[string]shared.ID) (shared.ID, bool) {
	if id, ok := assetMap[ca.ID]; ok && ca.ID != "" {
		return id, true
	}
	name := getAssetName(ca)
	if name == "" {
		return shared.ID{}, false
	}
	rt := resolveCTISAssetType(ca)
	name = asset.NormalizeName(name, rt.normType, rt.normSubType)
	stored := existingMap[name]
	if stored == nil || asset.IsGenericHostName(name) {
		return shared.ID{}, false
	}
	return stored.ID(), true
}
