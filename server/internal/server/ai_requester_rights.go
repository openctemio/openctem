package server

import (
	"context"
	"errors"

	"github.com/openctemio/openctem/server/internal/app/automation"
	"github.com/openctemio/openctem/server/pkg/domain/aiaccess"
	aitriagedom "github.com/openctemio/openctem/server/pkg/domain/aitriage"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// aiRequesterRights answers whether a person may have an AI triage of a finding
// now, outside a request: an active member with the permissions of the route,
// the finding in their data scope and its pentest campaign open to them.
type aiRequesterRights struct {
	auth      automation.StepAuthorizer
	campaigns interface {
		AssertAIAnswer(ctx context.Context, tenantID, findingID shared.ID) error
	}
	access interface {
		LevelOf(ctx context.Context, tenant, person shared.ID) (aiaccess.Level, error)
	}
	findings interface {
		GetByID(ctx context.Context, tenantID, id shared.ID) (*vulnerability.Finding, error)
	}
}

// MayTriage implements aitriage.RequesterRights. An error means unknown, never
// yes. A read that fails inside the scope or campaign check can also arrive as
// "not found", which is a no here.
func (r aiRequesterRights) MayTriage(ctx context.Context, tenantID, person, findingID shared.ID) (bool, error) {
	// The scope check of a person who may see everything does not read the
	// finding, so its organization is checked here.
	if _, err := r.findings.GetByID(ctx, tenantID, findingID); err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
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
	err := r.campaigns.AssertAIAnswer(asPerson, tenantID, findingID)
	if errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// Holds implements the rights of an AI check: may the person start or continue
// one now, and use AI. Each finding is asked for by itself (MayTriage), without
// the list of who can use AI: a check stands still when its person has no AI, it
// does not leave its findings out.
func (r aiRequesterRights) Holds(ctx context.Context, tenantID, person shared.ID) (bool, error) {
	for _, p := range []permission.Permission{permission.FindingsWrite, permission.AITriageTrigger} {
		_, err := r.auth.AuthorizeStep(ctx, automation.StepAuthorization{TenantID: tenantID, PrincipalID: person, Permission: p})
		if errors.Is(err, shared.ErrForbidden) || errors.Is(err, shared.ErrNotFound) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
	return r.UsesAI(ctx, tenantID, person)
}

// UsesAI implements aitriage.RequesterRights.
func (r aiRequesterRights) UsesAI(ctx context.Context, tenant, person shared.ID) (bool, error) {
	l, err := r.access.LevelOf(ctx, tenant, person)
	return err == nil && l.Covers(aiaccess.Use), err
}

// aiPaused answers whether an administrator stopped the AI work: that of the
// connection, or that of the organization.
func aiPaused(q aitriagedom.Queue) func(ctx context.Context, conn, tenantID string) (bool, error) {
	return func(ctx context.Context, conn, tenantID string) (bool, error) {
		scopes := []string{conn}
		if id, err := shared.IDFromString(tenantID); err == nil {
			scopes = append(scopes, aitriagedom.PauseOrg(id))
		}
		at, err := q.PausedSince(ctx, scopes...)
		return at != nil, err
	}
}
