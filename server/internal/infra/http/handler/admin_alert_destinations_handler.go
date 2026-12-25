package handler

import (
	"errors"
	"net/http"
	"time"

	"github.com/openctemio/openctem/server/internal/app/platformalert"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
)

// CodeNoOpenTest refuses an answer that is not for the last accepted test.
const CodeNoOpenTest = "NO_OPEN_TEST"

// AlertResultResponse is the outcome of one message.
type AlertResultResponse struct {
	// At is the time of the message; send it back as tested_at.
	At string `json:"at"`
	// Code: accepted, name_not_found, not_allowed, refused, certificate, too_slow, limited, rejected, sign_in, address_refused or failed.
	Code string `json:"code"`
	// Status is the HTTP status of an answer that was not a success.
	Status int `json:"status,omitempty"`
}

// AlertDestinationResponse is one place that receives the alerts. Never its address.
type AlertDestinationResponse struct {
	// ID: email or webhook.
	ID string `json:"id"`
	// State: off, not_confirmed, working or broken.
	State string `json:"state"`
	// Set says whether an address is stored.
	Set bool `json:"set"`
	// Host is the webhook's host name.
	Host string `json:"host,omitempty"`
	// Recipients is the number of active administrators who get the e-mail.
	Recipients  int                  `json:"recipients,omitempty"`
	LastMessage *AlertResultResponse `json:"last_message,omitempty"`
	LastTest    *AlertResultResponse `json:"last_test,omitempty"`
	BrokenSince string               `json:"broken_since,omitempty"`
	// AskSeen: the last test was accepted and nobody answered yet whether it was seen.
	AskSeen bool `json:"ask_seen"`
}

// AlertDestinationsResponse is every destination.
type AlertDestinationsResponse struct {
	// Reached is false when no destination works: alerts reach nobody.
	Reached      bool                       `json:"reached"`
	Destinations []AlertDestinationResponse `json:"destinations"`
}

// AlertDestinationSeenRequest answers "Did you see the test message?".
type AlertDestinationSeenRequest struct {
	Seen *bool `json:"seen"`
	// TestedAt is last_test.at of the test the answer is for.
	TestedAt string `json:"tested_at"`
}

func alertResult(r *platformalert.Result) *AlertResultResponse {
	if r == nil {
		return nil
	}
	return &AlertResultResponse{At: r.At.UTC().Format(time.RFC3339Nano), Code: r.Code, Status: r.Status}
}

func alertDestination(d platformalert.Destination) AlertDestinationResponse {
	out := AlertDestinationResponse{ID: d.ID, State: d.State, Set: d.Set, Host: d.Host, Recipients: d.Recipients,
		LastMessage: alertResult(d.LastMessage), LastTest: alertResult(d.LastTest), AskSeen: d.AskSeen}
	if d.BrokenSince != nil {
		out.BrokenSince = d.BrokenSince.UTC().Format(time.RFC3339)
	}
	return out
}

// ListAlertDestinations returns where alerts go and whether they arrive.
// @Summary      List the alert destinations
// @Description  Every place that receives the alerts for administrators, with its state, the last real message and the last test. The address and the receiver's own answer are never returned. Any administrator.
// @Tags         Admin System
// @Produce      json
// @Success      200  {object}  AlertDestinationsResponse
// @Security     AdminAuth
// @Router       /admin/alert-destinations [get]
func (h *AdminPlatformSettingsHandler) ListAlertDestinations(w http.ResponseWriter, r *http.Request) {
	l, err := h.AlertDestinations.List(r.Context())
	if err != nil {
		h.writeDestinationError(w, err)
		return
	}
	out := AlertDestinationsResponse{Reached: l.Reached, Destinations: make([]AlertDestinationResponse, 0, len(l.Destinations))}
	for _, d := range l.Destinations {
		out.Destinations = append(out.Destinations, alertDestination(d))
	}
	writeJSON(w, http.StatusOK, out)
}

// TestAlertDestination sends a test message.
// @Summary      Send a test message to an alert destination
// @Description  Sends a test the same way as a real alert (for e-mail: to every active administrator) and returns the destination with the result as last_test. A test that was not accepted is a result, not an error. Audited. Super admin.
// @Tags         Admin System
// @Produce      json
// @Param        id   path      string  true  "email or webhook"
// @Success      200  {object}  AlertDestinationResponse
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Failure      429  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/alert-destinations/{id}/test [post]
func (h *AdminPlatformSettingsHandler) TestAlertDestination(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	d, err := h.AlertDestinations.Test(r.Context(), actor, r.PathValue("id"), middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeDestinationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, alertDestination(d))
}

// AnswerAlertDestination keeps the answer to "Did you see the test message?".
// @Summary      Say whether the test message was seen
// @Description  Yes confirms the destination, no marks it broken. The answer is for one test (tested_at) and is refused when that is not the last accepted test. Audited. Super admin.
// @Tags         Admin System
// @Accept       json
// @Produce      json
// @Param        id       path      string                       true  "email or webhook"
// @Param        request  body      AlertDestinationSeenRequest  true  "Answer"
// @Success      200  {object}  AlertDestinationResponse
// @Failure      400  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     AdminAuth
// @Router       /admin/alert-destinations/{id}/seen [post]
func (h *AdminPlatformSettingsHandler) AnswerAlertDestination(w http.ResponseWriter, r *http.Request) {
	actor := requireActor(w, r)
	if actor == nil {
		return
	}
	var req AlertDestinationSeenRequest
	if !decodeSetting(w, r, &req) {
		return
	}
	at, err := time.Parse(time.RFC3339Nano, req.TestedAt)
	if err != nil || req.Seen == nil {
		apierror.BadRequest("send seen and the time of the test (tested_at)").WriteJSON(w)
		return
	}
	d, err := h.AlertDestinations.Seen(r.Context(), actor, r.PathValue("id"), *req.Seen, at, middleware.ClientIP(r), r.UserAgent())
	if err != nil {
		h.writeDestinationError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, alertDestination(d))
}

func (h *AdminPlatformSettingsHandler) writeDestinationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, platformalert.ErrUnknownDestination):
		apierror.NotFound("alert destination").WriteJSON(w)
	case errors.Is(err, platformalert.ErrNotConfigured):
		apierror.New(http.StatusConflict, CodeSettingNotConfigured, "This destination is not set up").WriteJSON(w)
	case errors.Is(err, platformalert.ErrNoOpenTest):
		apierror.New(http.StatusConflict, CodeNoOpenTest, "Another test was sent or this one was already answered; reload the page").WriteJSON(w)
	default:
		h.writeSettingError(w, "alert destination", err)
	}
}
