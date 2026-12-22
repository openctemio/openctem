package asset

// The exposure floor. A source that did not reach an asset says something
// about where it stood, not about the asset, so only a person or an inventory
// source (a connector, a trusted collector) lowers an asset's exposure. A
// scan, a CI run, an upload or a feed only raises it. The organization's
// source precedence does not change this.

// exposureLevels orders the exposures from least to most exposed. Unknown is
// above restricted: an unknown exposure keeps an exploited finding urgent, a
// restricted or private one does not.
var exposureLevels = map[string]int{
	string(ExposureIsolated):   1,
	string(ExposurePrivate):    2,
	string(ExposureRestricted): 3,
	string(ExposureUnknown):    4,
	string(ExposurePublic):     5,
}

// MayLowerExposure reports whether a source of kind k may lower the exposure
// an asset shows.
func (k SourceKind) MayLowerExposure() bool {
	return k == SourceKindManual || k == SourceKindIntegration
}

// applyExposureFloor splits the observations that may decide the exposure of
// an asset showing current from the claims that would lower it, or hold it
// below what another counted source states, without the right to.
func applyExposureFloor(eligible []AttributeObservation, current string) (kept, refused []AttributeObservation) {
	floor := exposureLevels[current]
	for _, o := range eligible {
		floor = max(floor, exposureLevels[o.Value])
	}
	for _, o := range eligible {
		if !o.Kind.MayLowerExposure() && exposureLevels[o.Value] < floor {
			refused = append(refused, o)
			continue
		}
		kept = append(kept, o)
	}
	return kept, refused
}

// WeakerExposureClaim reports whether in, from the same source as stored,
// states a lower exposure that the source may not lower to: its stored
// evidence is kept.
func WeakerExposureClaim(stored, in AttributeObservation) bool {
	return in.Attribute == AttrExposure && !in.Kind.MayLowerExposure() &&
		exposureLevels[in.Value] < exposureLevels[stored.Value]
}
