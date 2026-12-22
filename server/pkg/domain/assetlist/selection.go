package assetlist

import "github.com/openctemio/openctem/server/pkg/domain/assetselection"

// ParseSelection reads and checks a rule that chooses assets, over the
// inventory's fields (docs/architecture/asset-selection.md).
func ParseSelection(raw []byte, purpose assetselection.Purpose) (*assetselection.Selection, error) {
	return assetselection.Parse(raw, purpose, Fields)
}
