package asset

import "slices"

// loadedCopy is an asset as the store read it.
type loadedCopy struct {
	asset      *Asset
	properties []byte
}

// RememberLoaded keeps the asset as it is now, with its properties as stored
// (JSON), so the store's next write holds only what was changed since. Someone
// else may have changed the rest in the meantime.
func (a *Asset) RememberLoaded(properties []byte) {
	c := *a
	// Both lists are edited in place.
	c.tags, c.complianceScope = slices.Clone(a.tags), slices.Clone(a.complianceScope)
	c.loaded = nil
	a.loaded = &loadedCopy{asset: &c, properties: properties}
}

// Loaded is what RememberLoaded kept; nil for an asset that was not read from
// the store.
func (a *Asset) Loaded() (*Asset, []byte) {
	if a.loaded == nil {
		return nil, nil
	}
	return a.loaded.asset, a.loaded.properties
}
