package handler

// Where a sensor stands (docs/architecture/sensors.md): PUT
// /api/v1/sensors/{id}/position for an organization's own sensor, and the
// console's action for a shared one.

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SensorPositionRequest says where a sensor stands.
type SensorPositionRequest struct {
	// Position is inside (the network it scans) or outside (on the internet).
	Position string `json:"position" enums:"inside,outside"`
}

// SetPosition handles PUT /api/v1/sensors/{id}/position.
//
// @Summary      Say where a sensor stands
// @Description  inside (the network it scans) or outside (on the internet). Results of jobs the sensor takes from now on carry it, and only results from outside count as the view from the internet; what it reported before keeps its label. Nothing the sensor sends changes it. Needs sensors:write; another organization's sensor and a shared one are 404. Audited with the earlier value.
// @Tags         Sensors
// @Accept       json
// @Produce      json
// @Param        id    path      string                 true  "Sensor ID"
// @Param        body  body      SensorPositionRequest  true  "Position"
// @Success      200   {object}  SensorResponse
// @Failure      400   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensors/{id}/position [put]
func (h *SensorHandler) SetPosition(w http.ResponseWriter, r *http.Request) {
	var req SensorPositionRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return
	}
	a, err := h.service.SetSensorPosition(r.Context(), middleware.GetTenantID(r.Context()), chi.URLParam(r, "id"),
		sensor.Position(req.Position), h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h.toSensorResponse(r.Context(), a))
}

// SharedSensorPositionRequest says where a shared sensor stands, with the
// reason and the authenticator code every fleet action takes.
type SharedSensorPositionRequest struct {
	SharedFleetReasonRequest
	// Position is inside or outside (on the internet).
	Position string `json:"position" enums:"inside,outside"`
}

// SetPosition says where a shared sensor stands.
// @Summary      Say where a shared sensor stands
// @Description  Super admin with a reason and a fresh authenticator code (route-level step-up). Results of jobs it takes from now on carry the position; earlier ones keep theirs. An organization's own sensor is 404, a retired one 409. Audited (critical) with the earlier value.
// @Tags         Admin System
// @Accept       json
// @Param        sensor_id  path  string                       true  "Shared sensor ID"
// @Param        request    body  SharedSensorPositionRequest  true  "Position and reason"
// @Success      204
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Router       /admin/shared-sensors/{sensor_id}/position [post]
func (h *AdminSharedFleetHandler) SetPosition(w http.ResponseWriter, r *http.Request) {
	id, err := shared.IDFromString(chi.URLParam(r, "sensor_id"))
	if err != nil {
		apierror.NotFound("Shared sensor").WriteJSON(w)
		return
	}
	var req SharedSensorPositionRequest
	c, ok := h.changeInto(w, r, &req, &req.SharedFleetReasonRequest)
	if !ok {
		return
	}
	if err := h.svc.SetPosition(r.Context(), id, sensor.Position(req.Position), c); err != nil {
		h.writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
