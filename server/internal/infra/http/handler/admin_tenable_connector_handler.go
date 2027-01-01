package handler

// Which organization the platform's own Tenable.sc connector serves
// (console System > Platform sensors). Design:
// docs/architecture/tenable-sc-connector.md.

import (
	"context"
	"net/http"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/platformchange"
	"github.com/openctemio/openctem/server/internal/app/tenablesc"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

const (
	tenableConnectorWhat = "Tenable.sc connector setting"
	tenableConnectorPath = "/api/v1/admin/settings/tenable-connector"
)

// IntegrationsByProvider lists one organization's connections of a provider.
type IntegrationsByProvider interface {
	ListByProvider(ctx context.Context, tenantID integration.ID, provider integration.Provider) ([]*integration.Integration, error)
}

// TenableConnectorOrganization is an organization as the setting shows it.
type TenableConnectorOrganization struct {
	ID string `json:"id"`
	// Name and Status are empty for a deleted organization.
	Name   string `json:"name"`
	Status string `json:"status"`
}

// TenableConnectorResponse is the setting.
type TenableConnectorResponse struct {
	// Organization is the named organization, null when none is.
	Organization *TenableConnectorOrganization `json:"organization"`
	// Previous used the connector before and serves nobody until named.
	Previous *TenableConnectorOrganization `json:"previous"`
	// State is not_installed, not_chosen, previously_used,
	// waiting_connector, running, lost_connection, organization_suspended or
	// organization_deleted.
	State string `json:"state"`
	// Affected counts the connections on this platform of the named (or
	// previous) organization.
	Affected int `json:"affected"`
	Version  int `json:"version"`
	SettingChange
}

// UpdateTenableConnectorRequest names the organization, or none (null).
type UpdateTenableConnectorRequest struct {
	OrganizationID *string `json:"organization_id"`
	Version        int     `json:"version"`
}

func connectorOrganization(o *bundledconnector.Organization) *TenableConnectorOrganization {
	if o == nil {
		return nil
	}
	return &TenableConnectorOrganization{ID: o.ID.String(), Name: o.Name, Status: string(o.Status)}
}

func (h *AdminPlatformSettingsHandler) platformPlacements(ctx context.Context, org shared.ID) (int, error) {
	if h.TenableIntegrations == nil {
		return 0, nil
	}
	list, err := h.TenableIntegrations.ListByProvider(ctx, org, integration.ProviderTenable)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, intg := range list {
		if cc, err := tenablesc.ParseConnectorConfig(intg); err == nil && cc.Platform() {
			n++
		}
	}
	return n, nil
}

func (h *AdminPlatformSettingsHandler) writeTenableConnector(w http.ResponseWriter, r *http.Request) {
	c, err := h.TenableConnector.Chosen(r.Context())
	if err != nil {
		h.writeSettingError(w, tenableConnectorWhat, err)
		return
	}
	res := TenableConnectorResponse{
		Organization: connectorOrganization(c.Organization), Previous: connectorOrganization(c.Previous),
		State: c.State, Version: c.Version, SettingChange: h.change(r.Context(), c.ChangedAt, c.ChangedBy),
	}
	of := c.Organization
	if of == nil {
		of = c.Previous
	}
	if of != nil {
		if res.Affected, err = h.platformPlacements(r.Context(), of.ID); err != nil {
			h.writeSettingError(w, tenableConnectorWhat, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// GetTenableConnector returns which organization the platform's connector serves.
// @Summary      Get who uses this platform's Tenable.sc connector
// @Description  The one named organization (or none), the state of the connector and how many of its connections run on it.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  TenableConnectorResponse
// @Security     AdminAuth
// @Router       /admin/settings/tenable-connector [get]
func (h *AdminPlatformSettingsHandler) GetTenableConnector(w http.ResponseWriter, r *http.Request) {
	h.writeTenableConnector(w, r)
}

// UpdateTenableConnector names the organization the platform's connector serves.
// @Summary      Choose who uses this platform's Tenable.sc connector
// @Description  Names one organization, or none (null). That organization's connections send their Tenable.sc keys to the connector: platform owner permission (platform.settings.network) and a fresh step-up; another platform owner's approval when the second approval is on. Whoever had it before loses it at once: its connector is revoked and its open jobs are canceled. Audited critical and written to each organization's own log.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        request  body      UpdateTenableConnectorRequest  true  "Organization"
// @Success      200  {object}  TenableConnectorResponse
// @Failure      400  {object}  apierror.Error "not an existing, active organization"
// @Failure      409  {object}  apierror.Error "a stale version"
// @Failure      428  {object}  apierror.Error "SECOND_APPROVAL_REQUIRED"
// @Security     AdminAuth
// @Router       /admin/settings/tenable-connector [put]
func (h *AdminPlatformSettingsHandler) UpdateTenableConnector(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req UpdateTenableConnectorRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	var org *shared.ID
	if req.OrganizationID != nil {
		id, err := shared.IDFromString(*req.OrganizationID)
		if err != nil {
			apierror.BadRequest("organization_id is not an id").WriteJSON(w)
			return
		}
		org = &id
	}
	ctx := r.Context()
	if err := h.TenableConnector.CheckChoose(ctx, org, req.Version); err != nil {
		h.writeSettingError(w, tenableConnectorWhat, err)
		return
	}
	before, err := h.TenableConnector.Chosen(ctx)
	if err != nil {
		h.writeSettingError(w, tenableConnectorWhat, err)
		return
	}
	var losing *bundledconnector.Organization
	if p := before.Organization; p != nil && (org == nil || !p.ID.Equals(*org)) {
		losing = p
	}
	gaining := org != nil && (before.Organization == nil || !before.Organization.ID.Equals(*org))

	// SECURITY: the named organization's keys go to the platform's connector.
	// With the second approval on (or unreadable), naming it needs another
	// owner. Taking it away never does.
	var grant *adminapproval.Grant
	if gaining && h.secondApprovalAsked(ctx) {
		g, ok := requireSecondApproval(w, r, h.approvals, actor, admin.ApprovalTenableConnectorOrganization,
			"tenant:"+org.String(), h.logger)
		if !ok {
			return
		}
		grant = g
	}

	var change bundledconnector.Change
	save := func() error {
		var err error
		change, err = h.TenableConnector.Choose(ctx, org, req.Version, actor.ID())
		return err
	}
	// Each organization concerned gets its own entry, written before the
	// change: without it the change is not made.
	record := func(id shared.ID, offered bool, next func() error) func() error {
		return func() error {
			return h.PlatformChanges.Apply(ctx, platformchange.Change{
				TenantID: id, Item: bundledconnector.SettingKey, Name: "This platform's Tenable.sc connector",
				Before: platformchange.Values{"offered": !offered}, After: platformchange.Values{"offered": offered},
			}, next)
		}
	}
	// A deleted organization has no log to write to.
	if losing != nil && losing.Status != "" {
		save = record(losing.ID, false, save)
	}
	if gaining {
		save = record(*org, true, save)
	}
	if err := save(); err != nil {
		releaseSecondApproval(r, h.approvals, actor, grant)
		h.writeSettingError(w, tenableConnectorWhat, err)
		return
	}
	if change.RetireError != nil {
		h.logger.Error("the previous Tenable.sc connector was not revoked; it gets no keys",
			"error", sanitizeLogField(change.RetireError.Error()))
	}
	// Both sides stay on record. An organization that only "used it before"
	// and has no connector recorded is not in change.Previous, and this save
	// replaces it in the setting.
	previous := change.Previous
	if previous == nil && gaining && before.Previous != nil && !before.Previous.ID.Equals(*org) {
		previous = &before.Previous.ID
	}
	h.TenableAudit.Record(ctx, actor, consolesetting.Change{
		Action: bundledconnector.ActionChosen, Key: bundledconnector.SettingKey,
		Title: "Who uses this platform's Tenable.sc connector", Method: http.MethodPut, Path: tenableConnectorPath,
		Critical: true, Notify: true,
		Details: map[string]any{
			"organization_id": idOrEmpty(org), "previous_organization_id": idOrEmpty(previous),
			"previous_connector_revoked": change.Sensor != nil && change.RetireError == nil,
		},
	}, middleware.ClientIP(r), r.UserAgent())
	h.writeTenableConnector(w, r)
}
