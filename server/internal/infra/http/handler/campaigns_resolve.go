package handler

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/compliance"
	"github.com/openctemio/openctem/server/internal/app/exposure"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/campaign"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// testCampaignNames answers the name of a Test campaign the caller may read:
// an administrator reads every campaign of the organization, anyone else the
// campaigns they are on the team of. shared.ErrNotFound for the rest.
type testCampaignNames interface {
	TestCampaignName(ctx context.Context, tenantID, id, userID string, admin bool) (string, error)
}

// fixCampaignNames answers the name of a Fix campaign the caller may see
// (the kind's own data scope). shared.ErrNotFound for the rest.
type fixCampaignNames interface {
	FixCampaignName(ctx context.Context, tenantID, id string) (string, error)
}

type pentestCampaignNames struct{ svc *compliance.PentestService }

func (p pentestCampaignNames) TestCampaignName(ctx context.Context, tenantID, id, userID string, admin bool) (string, error) {
	if !admin {
		role, err := p.svc.GetUserCampaignRole(ctx, tenantID, id, userID)
		if err != nil && !errors.Is(err, shared.ErrNotFound) { //errmap:ok not found means "not on the team", never an error answer
			return "", err
		}
		if err != nil || role == "" {
			return "", shared.ErrNotFound
		}
	}
	c, err := p.svc.GetCampaign(ctx, tenantID, id)
	if err != nil {
		return "", err
	}
	return c.Name(), nil
}

type fixCampaignNamesOf struct {
	svc *exposure.RemediationCampaignService
}

func (f fixCampaignNamesOf) FixCampaignName(ctx context.Context, tenantID, id string) (string, error) {
	v, err := f.svc.GetCampaign(ctx, tenantID, id)
	if err != nil {
		return "", err
	}
	return v.Campaign.Name(), nil
}

// CampaignKindResponse is the kind of one campaign.
type CampaignKindResponse struct {
	Kind string `json:"kind" enums:"test,fix"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Resolve answers which kind a campaign id is, so one address
// (/campaigns/<id>) opens either kind.
// @Summary      Which kind a campaign is
// @Description  Answers the kind and name of a campaign the caller may read (Test: on its team or an administrator, Fix: in the caller's data scope, each with its permission and module). An unknown id, another organization's campaign, a campaign the caller is not on, a kind the caller may not read and a disabled module all answer the same 404.
// @Tags         Campaigns
// @Produce      json
// @Param        id   path  string  true  "Campaign ID"
// @Success      200  {object}  CampaignKindResponse
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /campaigns/{id} [get]
func (h *CampaignsHandler) Resolve(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	tenantID := middleware.MustGetTenantID(ctx)
	id := chi.URLParam(r, "id")
	if _, err := uuid.Parse(id); err != nil {
		campaignNotFound(w)
		return
	}
	allowed := h.allowedKinds(r, tenantID)
	if allowed[campaign.KindTest] && h.testNames != nil {
		name, err := h.testNames.TestCampaignName(ctx, tenantID, id, middleware.GetUserID(ctx), middleware.IsAdmin(ctx))
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, CampaignKindResponse{Kind: string(campaign.KindTest), ID: id, Name: name})
			return
		case !errors.Is(err, shared.ErrNotFound): //errmap:ok not found means "try the next kind", one 404 for all refusals
			h.resolveFailed(w, err)
			return
		}
	}
	if allowed[campaign.KindFix] && h.fixNames != nil {
		name, err := h.fixNames.FixCampaignName(ctx, tenantID, id)
		switch {
		case err == nil:
			writeJSON(w, http.StatusOK, CampaignKindResponse{Kind: string(campaign.KindFix), ID: id, Name: name})
			return
		case !errors.Is(err, shared.ErrNotFound): //errmap:ok not found means "try the next kind", one 404 for all refusals
			h.resolveFailed(w, err)
			return
		}
	}
	campaignNotFound(w)
}

func (h *CampaignsHandler) resolveFailed(w http.ResponseWriter, err error) {
	h.logger.Error("failed to resolve a campaign", "error", err)
	apierror.InternalServerError("Failed to resolve the campaign").WriteJSON(w)
}

// campaignNotFound is the one answer for every campaign the caller may not
// read; it never says which reason applied.
func campaignNotFound(w http.ResponseWriter) { apierror.NotFound("Campaign").WriteJSON(w) }
