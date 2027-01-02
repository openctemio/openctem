package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// SensorPauseRequest is the body of a pause. Both fields are optional.
type SensorPauseRequest struct {
	// Until is when the sensor starts again by itself (RFC 3339). Absent:
	// until someone resumes it.
	Until *time.Time `json:"until,omitempty"`
	// Reason is shown to everyone in the organization who sees the sensor.
	Reason string `json:"reason,omitempty" maxLength:"200"`
}

// maxPauseBodyBytes bounds the pause request body.
const maxPauseBodyBytes = 4 << 10

// Pause handles POST /api/v1/sensors/{id}/pause
// @Summary      Pause sensor
// @Description  The sensor takes no new jobs; the jobs it is running finish and their results are accepted. It starts again by itself at `until` when given. Pausing a paused sensor replaces the end and the reason. A paused sensor still signs in: if its key is stolen, revoke it instead.
// @Tags         Sensors
// @Accept       json
// @Produce      json
// @Param        id    path      string              true   "Sensor ID"
// @Param        body  body      SensorPauseRequest  false  "End and reason"
// @Success      200   {object}  SensorResponse
// @Failure      400   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Failure      500   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensors/{id}/pause [post]
func (h *SensorHandler) Pause(w http.ResponseWriter, r *http.Request) {
	var req SensorPauseRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPauseBodyBytes))
	// No body at all pauses until someone resumes it.
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		apierror.BadRequest("Invalid request body: `until` is an RFC 3339 time, `reason` a text").WriteJSON(w)
		return
	}
	in := sensorapp.PauseInput{Until: req.Until, Reason: req.Reason}
	if by := pausingUser(r); !by.IsZero() {
		in.By = &by
	}
	a, err := h.service.PauseSensor(r.Context(), middleware.GetTenantID(r.Context()), chi.URLParam(r, "id"), in, h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.toSensorResponse(r.Context(), a))
}

// Resume handles POST /api/v1/sensors/{id}/resume
// @Summary      Resume sensor
// @Description  End a pause: the sensor takes jobs again. Resuming a sensor that is not paused changes nothing.
// @Tags         Sensors
// @Produce      json
// @Param        id   path      string  true  "Sensor ID"
// @Success      200  {object}  SensorResponse
// @Failure      404  {object}  apierror.Error
// @Failure      500  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /sensors/{id}/resume [post]
func (h *SensorHandler) Resume(w http.ResponseWriter, r *http.Request) {
	a, err := h.service.ResumeSensor(r.Context(), middleware.GetTenantID(r.Context()), chi.URLParam(r, "id"), h.buildAuditContext(r))
	if err != nil {
		h.handleServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.toSensorResponse(r.Context(), a))
}

// pausingUser is the signed-in user who pauses a sensor; zero when the caller
// is not a person.
func pausingUser(r *http.Request) shared.ID {
	if id := middleware.GetLocalUserID(r.Context()); !id.IsZero() {
		return id
	}
	id, err := shared.IDFromString(middleware.GetUserID(r.Context()))
	if err != nil {
		return shared.ID{}
	}
	return id
}
