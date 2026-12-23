package findingimport

import (
	"context"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// withUploadLabel gives the worker the label of the API key an upload was
// sent with; the request that carried it is over
// (docs/architecture/via-label.md). An upload from a person's session has
// none.
func withUploadLabel(ctx context.Context, tenantID shared.ID, c Caller) context.Context {
	if c.APIKeyID == "" {
		return ctx
	}
	var owner *shared.ID
	if id, err := shared.IDFromString(c.UserID); err == nil && !id.IsZero() {
		owner = &id
	}
	return vialabel.With(ctx, vialabel.APIKey(tenantID, owner, c.APIKeyID, c.APIKeyName))
}
