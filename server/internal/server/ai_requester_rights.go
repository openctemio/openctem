package server

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// aiRequesterRights answers whether a person may have an AI triage of a finding
// now, outside a request: an active member with the permissions of the route,
// the finding in their data scope and its pentest campaign open to them.
type aiRequesterRights struct {
	auth      automation.StepAuthorizer
	campaigns interface {
		AssertFindingCampaign(ctx context.Context, tenantID, findingID shared.ID) error
	}
}

// MayTriage implements aitriage.RequesterRights. An error means unknown, never
// yes.
func (r aiRequesterRights) MayTriage(ctx context.Context, tenantID, person, findingID shared.ID) (bool, error) {
	asPerson := ctx
	for _, p := range []permission.Permission{permission.FindingsWrite, permission.AITriageTrigger} {
		var err error
		asPerson, err = r.auth.AuthorizeStep(ctx, automation.StepAuthorization{
			TenantID: tenantID, PrincipalID: person, Permission: p, FindingIDs: []shared.ID{findingID},
		})
		if errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
	return r.campaigns.AssertFindingCampaign(asPerson, tenantID, findingID) == nil, nil
}
