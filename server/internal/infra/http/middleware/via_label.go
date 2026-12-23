package middleware

import (
	"context"

	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
)

// withConnectionLabel puts the label of a connected application on the
// request, taken from the connection itself. Every change the request makes
// carries it (docs/architecture/via-label.md). Ids that do not parse leave
// an incomplete label, with which the database layer refuses every change.
func withConnectionLabel(ctx context.Context, p *mcpoauthapp.Principal) context.Context {
	tenant, terr := shared.IDFromString(p.TenantID)
	person, perr := shared.IDFromString(p.UserID)
	if terr != nil || perr != nil {
		return vialabel.With(ctx, vialabel.Label{})
	}
	return vialabel.With(ctx, vialabel.Connected(tenant, person, p.ClientID, p.ClientName))
}
