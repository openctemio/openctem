package integration

import (
	"context"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// assetScopeSetter is the asset service's data-scope wiring.
type assetScopeSetter interface {
	SetDataScope(*datascope.Enforcer)
}

// wireAdminDataScope wires the production data-scope enforcer into an asset
// service built by a test rig. Reads on behalf of a person answer not found
// when no enforcer is wired (never "unrestricted"), so a rig that reads an
// asset needs one. The caller comes from the context (asCaller); without one
// it is a tenant administrator, which is what these rigs used to imply.
func wireAdminDataScope(t *testing.T, db *postgres.DB, svc assetScopeSetter) {
	t.Helper()
	admin := datascope.Caller{UserID: seedActUser(t, db.DB).String(), IsAdmin: true}
	svc.SetDataScope(datascope.New(postgres.NewDataScopeRepository(db), func(ctx context.Context) datascope.Caller {
		if c, ok := ctx.Value(actCallerKey{}).(datascope.Caller); ok {
			return c
		}
		return admin
	}, logger.NewNop()))
}
