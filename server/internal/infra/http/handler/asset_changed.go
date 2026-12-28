package handler

import (
	"errors"
	"net/http"

	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/asset"
)

// CodeAssetChanged is the 409 code of an asset edit refused because a field it
// was made on holds another value now (docs/specs/asset-two-editors.md).
const CodeAssetChanged apierror.Code = "ASSET_CHANGED"

// AssetChangedDetails is the body detail of a 409 ASSET_CHANGED: the current
// value of each field that differs, so the form can show both.
type AssetChangedDetails struct {
	AssetID string            `json:"asset_id"`
	Current map[string]string `json:"current"`
}

// writeAssetChanged answers a refused asset edit. It reports whether err was one.
func writeAssetChanged(w http.ResponseWriter, err error) bool {
	var changed *asset.ChangedError
	if !errors.As(err, &changed) {
		return false
	}
	e := apierror.New(http.StatusConflict, CodeAssetChanged,
		"Someone else changed this asset. Check the current value and try again.")
	e.Details = AssetChangedDetails{AssetID: changed.AssetID.String(), Current: changed.Current}
	e.WriteJSON(w)
	return true
}
