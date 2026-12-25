package server

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/datascope"
	"github.com/openctemio/openctem/server/pkg/domain/aicheck"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// aiCheckAs counts an AI check as one person sees it, outside a request: with
// the rights and the data scope they have now.
type aiCheckAs struct {
	rights aiRequesterRights
	scope  *datascope.Enforcer
	checks aicheck.Reads
}

// CountsAs implements aicheck.MailRights.
func (a aiCheckAs) CountsAs(ctx context.Context, tenant, check, person shared.ID) (n aicheck.Counts, may bool, err error) {
	if may, err = a.rights.Holds(ctx, tenant, person); err != nil || !may {
		return n, false, err
	}
	scope, err := a.scope.ForUser(ctx, tenant, person)
	if err != nil {
		return n, false, err
	}
	n, err = a.checks.CountsFor(ctx, tenant, check, scope)
	return n, err == nil, err
}
