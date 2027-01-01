package notification

import "github.com/openctemio/openctem/server/pkg/domain/shared"

// An asset-set notice is a notice about several assets. Its stored title and
// body describe all of them; a reader who may see only some gets a text built
// from those, and one who may see none does not get the notice.

// AssetLink is one asset a notice stands for.
type AssetLink struct {
	AssetID shared.ID
	// BecameExposed: a known asset that turned internet-facing.
	BecameExposed bool
	// ToReview: nobody has confirmed the asset is the organization's.
	ToReview bool
	// EdgeProvider names the provider of a shared front-end address.
	EdgeProvider string
}

// NoticeAsset is a linked asset as it is now.
type NoticeAsset struct {
	AssetLink
	Name     string
	Type     string
	Exposure string
}

// AssetViewers are the members who may see the same assets of a notice.
type AssetViewers struct {
	UserIDs []shared.ID
	Assets  []NoticeAsset
}

// IsAssetSet reports whether a notice of this type and resource stands for a
// list of assets rather than one.
func IsAssetSet(notificationType, resourceType string, resourceID *shared.ID) bool {
	return notificationType == TypeAssetDiscovered && resourceType == "asset" && resourceID == nil
}
