package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"

	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/app/scopereach"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/scanzone"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// Which sensor reaches a private range in scope
// (docs/specs/private-range-sensor.md).

// ScopeReach answers and applies the sensor of a private range
// (*scopereach.Service).
type ScopeReach interface {
	Ask(ctx context.Context, tenantID shared.ID, items []scopereach.Item) ([]scopereach.State, error)
	States(ctx context.Context, tenantID shared.ID, entries []*scopedom.Target) (map[string]scopereach.View, error)
	Allowed(ctx context.Context, tenantID, sensorID shared.ID, mayManageZones bool) error
	Choose(ctx context.Context, tenantID, sensorID shared.ID, entries []*scopedom.Target, actx auditapp.AuditContext) (map[string]scopereach.State, error)
	Approved(ctx context.Context, t *scopedom.Target, actx auditapp.AuditContext) error
	Rejected(ctx context.Context, t *scopedom.Target) error
}

// SetReach wires the sensor of private ranges; without it no entry carries
// a sensor state and a request that names a sensor is refused.
func (h *ScopeHandler) SetReach(s ScopeReach) { h.reach = s }

// ScopeSensorChoice is the sensor that joins when the entry is approved. The
// id and name are left out for a caller who may not read sensors.
type ScopeSensorChoice struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

// ChooseScopeSensorRequest names the sensor that reaches the entry's range.
type ChooseScopeSensorRequest struct {
	SensorID string `json:"sensor_id" validate:"required,uuid"`
}

// ScopeReachRequest lists values somebody is about to add to the scope.
type ScopeReachRequest struct {
	Items []BulkScopeTargetItem `json:"items" validate:"required,min=1,max=200,dive"`
}

// ScopeReachResponse has one state per value, in request order.
type ScopeReachResponse struct {
	// Sensor: not_needed, missing or too_wide.
	Sensor []string `json:"sensor"`
}

// addSensorStates says for each entry whether a sensor reaches its private
// range (best effort: without the field on a read error).
func (h *ScopeHandler) addSensorStates(r *http.Request, outs []*ScopeTargetResponse, targets []*scopedom.Target) {
	if h.reach == nil || len(targets) == 0 {
		return
	}
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		return
	}
	views, err := h.reach.States(r.Context(), tenantID, targets)
	if err != nil {
		h.logger.Warn("scope: sensors of private ranges", "error", logger.SanitizeError(err))
		return
	}
	mayRead := middleware.HasPermission(r.Context(), permission.SensorsRead.String())
	for i, t := range targets {
		v := views[t.ID().String()]
		outs[i].Sensor = string(v.State)
		if v.Choice != nil {
			outs[i].SensorChoice = &ScopeSensorChoice{}
			if mayRead {
				outs[i].SensorChoice.ID, outs[i].SensorChoice.Name = v.Choice.SensorID.String(), v.Choice.SensorName
			}
		}
	}
}

// chosenSensor reads the sensor a request names and refuses the request
// before anything is saved when the caller may not choose it. nil: none.
func (h *ScopeHandler) chosenSensor(w http.ResponseWriter, r *http.Request, raw string) (*shared.ID, bool) {
	if raw == "" {
		return nil, true
	}
	tenantID, terr := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	id, err := shared.IDFromString(raw)
	if terr != nil || err != nil || h.reach == nil {
		apierror.NotFound("Sensor").WriteJSON(w)
		return nil, false
	}
	err = h.reach.Allowed(r.Context(), tenantID, id, middleware.HasPermission(r.Context(), permission.ScanZonesWrite.String()))
	switch {
	case err == nil:
		return &id, true
	case errors.Is(err, scanzone.ErrSensorNotFound):
		apierror.NotFound("Sensor").WriteJSON(w)
	default:
		h.handleServiceError(w, "Sensor", err)
	}
	return nil, false
}

// chooseSensor gives the saved entries the chosen sensor. The entries stay
// whatever happens: a failure is logged and answered as the entry's state.
func (h *ScopeHandler) chooseSensor(r *http.Request, sensorID *shared.ID, targets []*scopedom.Target) map[string]scopereach.State {
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil || sensorID == nil || h.reach == nil || len(targets) == 0 {
		return nil
	}
	out, err := h.reach.Choose(r.Context(), tenantID, *sensorID, targets, buildScanZoneAuditContext(r))
	if err != nil {
		h.logger.Error("scope: the chosen sensor was not saved", "error", logger.SanitizeError(err))
	}
	if out == nil {
		out = make(map[string]scopereach.State, len(targets))
		for _, t := range targets {
			out[t.ID().String()] = scopereach.Failed
		}
	}
	return out
}

// sensorApproved applies the waiting choice of an entry that just came into
// effect; the entry is in effect either way.
func (h *ScopeHandler) sensorApproved(r *http.Request, t *scopedom.Target) {
	if h.reach == nil {
		return
	}
	if err := h.reach.Approved(r.Context(), t, buildScanZoneAuditContext(r)); err != nil {
		h.logger.Error("scope: the chosen sensor was not applied at approval", "entry", t.ID().String(), "error", logger.SanitizeError(err))
	}
}

// sensorRejected drops the waiting choice of a rejected entry.
func (h *ScopeHandler) sensorRejected(r *http.Request, t *scopedom.Target) {
	if h.reach == nil {
		return
	}
	if err := h.reach.Rejected(r.Context(), t); err != nil {
		h.logger.Warn("scope: drop the chosen sensor of a rejected entry", "entry", t.ID().String(), "error", logger.SanitizeError(err))
	}
}

// visibleTarget reads an entry the caller may see; an entry of a private
// program hidden from them is not found.
func (h *ScopeHandler) visibleTarget(w http.ResponseWriter, r *http.Request) (*scopedom.Target, bool) {
	target, ok := h.targetBefore(w, r, middleware.MustGetTenantID(r.Context()), chi.URLParam(r, "id"))
	if !ok {
		return nil, false
	}
	pid := target.ProgramID()
	if pid == nil {
		return target, true
	}
	hidden, err := h.hiddenProgramIDs(r)
	if err != nil {
		h.handleServiceError(w, "Scope target", err)
		return nil, false
	}
	if slices.Contains(hidden, pid.String()) {
		apierror.NotFound("Scope target").WriteJSON(w)
		return nil, false
	}
	return target, true
}

// ChooseTargetSensor handles POST /api/v1/scope/targets/{id}/sensor
// @Summary      Choose the sensor of a private range
// @Description  Give the private address or range of a scope entry a sensor of the organization, through its scan zones. An entry in effect gets it at once; for an entry that waits for approval the choice waits too and is applied when the entry takes effect. Needs sensors:zones:write. Nothing changes when a sensor already reaches the range (sensor: not_needed). Audited.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        id    path      string                    true  "Target ID"
// @Param        body  body      ChooseScopeSensorRequest  true  "The sensor"
// @Success      200   {object}  ScopeTargetResponse
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/{id}/sensor [post]
func (h *ScopeHandler) ChooseTargetSensor(w http.ResponseWriter, r *http.Request) {
	var req ChooseScopeSensorRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	target, ok := h.visibleTarget(w, r)
	if !ok {
		return
	}
	sensorID, ok := h.chosenSensor(w, r, req.SensorID)
	if !ok {
		return
	}
	states := h.chooseSensor(r, sensorID, []*scopedom.Target{target})
	out := h.targetOut(r, target)
	out.Sensor = string(states[target.ID().String()])
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// AskReach handles POST /api/v1/scope/targets/reach
// @Summary      Which values need a sensor
// @Description  For each value somebody is about to add to the scope: whether it is a private address or range that no sensor reaches yet (missing), one no scan zone can hold in one piece (too_wide), or neither (not_needed). Writes nothing.
// @Tags         Scope
// @Accept       json
// @Produce      json
// @Param        body  body      ScopeReachRequest  true  "The values"
// @Success      200   {object}  ScopeReachResponse
// @Failure      400   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /scope/targets/reach [post]
func (h *ScopeHandler) AskReach(w http.ResponseWriter, r *http.Request) {
	var req ScopeReachRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid JSON").WriteJSON(w)
		return
	}
	if err := h.validator.Validate(req); err != nil {
		h.handleValidationError(w, err)
		return
	}
	out := ScopeReachResponse{Sensor: make([]string, len(req.Items))}
	for i := range out.Sensor {
		out.Sensor[i] = string(scopereach.NotNeeded)
	}
	tenantID, err := shared.IDFromString(middleware.MustGetTenantID(r.Context()))
	if err != nil {
		apierror.BadRequest("Invalid tenant").WriteJSON(w)
		return
	}
	if h.reach != nil {
		items := make([]scopereach.Item, len(req.Items))
		for i, it := range req.Items {
			items[i] = scopereach.Item{Type: scopedom.TargetType(it.TargetType), Pattern: it.Pattern}
		}
		states, err := h.reach.Ask(r.Context(), tenantID, items)
		if err != nil {
			h.handleServiceError(w, "Scan zones", err)
			return
		}
		for i, s := range states {
			out.Sensor[i] = string(s)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
