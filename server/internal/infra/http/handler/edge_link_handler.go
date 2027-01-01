package handler

// External attack-surface sync links (docs/architecture/external-asm-sync.md).
// The tenant comes from the session only; responses never carry key
// material (edgesync.View), and the pairing code is returned once, on
// create, with Cache-Control: no-store.

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/edgesync"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/edgelink"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// EdgeLinkHandler serves the console API of edge links.
type EdgeLinkHandler struct {
	svc    *edgesync.Service
	logger *logger.Logger
}

// NewEdgeLinkHandler creates the handler.
func NewEdgeLinkHandler(svc *edgesync.Service, log *logger.Logger) *EdgeLinkHandler {
	return &EdgeLinkHandler{svc: svc, logger: log.With("handler", "edge_link")}
}

// CreateEdgeLinkRequest is a new link.
type CreateEdgeLinkRequest struct {
	Name          string `json:"name"`
	Mailbox       string `json:"mailbox"`
	RelaySensorID string `json:"relay_sensor_id"`
	// Transport is bucket (default), tunnel, public or folder.
	Transport string `json:"transport,omitempty"`
	// AllowedAddresses (public only) are the addresses or CIDR ranges the
	// relay sensor connects from.
	AllowedAddresses []string `json:"allowed_addresses,omitempty"`
}

// EdgeLinkRelayListResponse is the organization's sensors and whether each
// can be a relay.
type EdgeLinkRelayListResponse struct {
	Data []edgesync.Relay `json:"data"`
}

// ApproveEdgeLinkRequest carries the check the person read on the edge host.
type ApproveEdgeLinkRequest struct {
	Check string `json:"check"`
}

// EdgeLinkListResponse is the organization's links.
type EdgeLinkListResponse struct {
	Data []edgesync.View `json:"data"`
}

const maxEdgeLinkBody = 4 << 10

func decodeEdgeLinkBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxEdgeLinkBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	}
	return true
}

func writeEdgeLinkJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *EdgeLinkHandler) tenant(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	tid, err := shared.IDFromString(middleware.GetTenantID(r.Context()))
	if err != nil || tid.IsZero() {
		apierror.Unauthorized("Tenant context required").WriteJSON(w)
		return shared.ID{}, false
	}
	return tid, true
}

func (h *EdgeLinkHandler) linkID(w http.ResponseWriter, r *http.Request) (shared.ID, bool) {
	id, err := shared.IDFromString(chi.URLParam(r, "id"))
	if err != nil {
		apierror.NotFound("Edge link").WriteJSON(w)
		return shared.ID{}, false
	}
	return id, true
}

func edgeLinkActor(r *http.Request) *shared.ID {
	id := middleware.GetLocalUserID(r.Context())
	if id.IsZero() {
		return nil
	}
	return &id
}

// List godoc
// @Summary      List the organization's edge sensor links
// @Tags         Integrations
// @Produce      json
// @Success      200  {object}  EdgeLinkListResponse
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/edge-links [get]
func (h *EdgeLinkHandler) List(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	links, err := h.svc.List(r.Context(), tid)
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeEdgeLinkJSON(w, http.StatusOK, EdgeLinkListResponse{Data: links})
}

// Relays godoc
// @Summary      List the sensors that can be a relay, and what the others lack
// @Tags         Integrations
// @Produce      json
// @Success      200  {object}  EdgeLinkRelayListResponse
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/edge-links/relays [get]
func (h *EdgeLinkHandler) Relays(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	relays, err := h.svc.Relays(r.Context(), tid)
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeEdgeLinkJSON(w, http.StatusOK, EdgeLinkRelayListResponse{Data: relays})
}

// Get godoc
// @Summary      Get an edge sensor link
// @Tags         Integrations
// @Produce      json
// @Param        id   path      string  true  "Link id"
// @Success      200  {object}  edgesync.View
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/edge-links/{id} [get]
func (h *EdgeLinkHandler) Get(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := h.linkID(w, r)
	if !ok {
		return
	}
	v, err := h.svc.Get(r.Context(), tid, id)
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeEdgeLinkJSON(w, http.StatusOK, v)
}

// Create godoc
// @Summary      Add an edge sensor (returns the pairing code once)
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        body  body      CreateEdgeLinkRequest  true  "Link"
// @Success      201   {object}  edgesync.CreateResult
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/edge-links [post]
func (h *EdgeLinkHandler) Create(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	var req CreateEdgeLinkRequest
	if !decodeEdgeLinkBody(w, r, &req) {
		return
	}
	res, err := h.svc.Create(r.Context(), edgesync.CreateInput{
		TenantID: tid, ActorID: edgeLinkActor(r), Name: req.Name, Mailbox: req.Mailbox, RelaySensorID: req.RelaySensorID,
		Transport: req.Transport, AllowedAddresses: req.AllowedAddresses,
	}, buildScanZoneAuditContext(r))
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeEdgeLinkJSON(w, http.StatusCreated, res)
}

// Approve godoc
// @Summary      Approve an edge sensor by typing the check it printed
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        id    path      string                  true  "Link id"
// @Param        body  body      ApproveEdgeLinkRequest  true  "The check the edge printed"
// @Success      200   {object}  edgesync.View
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Failure      404   {object}  apierror.Error
// @Failure      409   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/edge-links/{id}/approve [post]
func (h *EdgeLinkHandler) Approve(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := h.linkID(w, r)
	if !ok {
		return
	}
	var req ApproveEdgeLinkRequest
	if !decodeEdgeLinkBody(w, r, &req) {
		return
	}
	v, err := h.svc.Approve(r.Context(), tid, id, req.Check, edgeLinkActor(r), buildScanZoneAuditContext(r))
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeEdgeLinkJSON(w, http.StatusOK, v)
}

// Revoke godoc
// @Summary      Disconnect an edge sensor
// @Tags         Integrations
// @Produce      json
// @Param        id   path      string  true  "Link id"
// @Success      200  {object}  edgesync.View
// @Failure      401  {object}  apierror.Error
// @Failure      403  {object}  apierror.Error
// @Failure      404  {object}  apierror.Error
// @Failure      409  {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/edge-links/{id}/revoke [post]
func (h *EdgeLinkHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	tid, ok := h.tenant(w, r)
	if !ok {
		return
	}
	id, ok := h.linkID(w, r)
	if !ok {
		return
	}
	v, err := h.svc.Revoke(r.Context(), tid, id, buildScanZoneAuditContext(r))
	if err != nil {
		h.handleError(w, err)
		return
	}
	writeEdgeLinkJSON(w, http.StatusOK, v)
}

// BucketSetup godoc
// @Summary      Write the texts that set up a bucket drop-off point (no keys)
// @Description  Bucket policy, cleanup rule, both settings files and, for AWS, a script for your own cloud shell. It takes no key and stores nothing.
// @Tags         Integrations
// @Accept       json
// @Produce      json
// @Param        body  body      edgesync.BucketSetupRequest  true  "Bucket"
// @Success      200   {object}  edgesync.BucketSetup
// @Failure      400   {object}  apierror.Error
// @Failure      401   {object}  apierror.Error
// @Failure      403   {object}  apierror.Error
// @Security     BearerAuth
// @Router       /integrations/edge-links/bucket-setup [post]
func (h *EdgeLinkHandler) BucketSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.tenant(w, r); !ok {
		return
	}
	var req edgesync.BucketSetupRequest
	if !decodeEdgeLinkBody(w, r, &req) {
		return
	}
	out, err := edgesync.NewBucketSetup(req)
	if err != nil {
		apierror.BadRequest("Invalid bucket, region, endpoint or mailbox: use the plain bucket name and region, and https://host[:port] for a server that is not AWS.").WriteJSON(w)
		return
	}
	writeEdgeLinkJSON(w, http.StatusOK, out)
}

// handleError answers with fixed texts only: no service error text, no id.
func (h *EdgeLinkHandler) handleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, shared.ErrNotFound):
		apierror.NotFound("Edge link").WriteJSON(w)
	case errors.Is(err, edgelink.ErrCheckMismatch):
		apierror.New(http.StatusBadRequest, "EDGE_CHECK_MISMATCH",
			"That is not the check the edge printed. Read the 12 digits on the edge host again; the fifth wrong try ends this pairing.").WriteJSON(w)
	case errors.Is(err, edgelink.ErrTooManyTries):
		apierror.New(http.StatusConflict, "EDGE_PAIRING_ENDED",
			"Too many wrong checks: this pairing ended and its keys are deleted. Add the edge again.").WriteJSON(w)
	case errors.Is(err, edgesync.ErrTransport):
		apierror.BadRequest("Invalid transport or allowed addresses: transport is bucket, tunnel, public or folder; only public takes allowed addresses (1 to 16 addresses or CIDR ranges, not everything).").WriteJSON(w)
	case errors.Is(err, edgesync.ErrRelay):
		apierror.New(http.StatusBadRequest, "EDGE_RELAY_UNUSABLE",
			"The relay must be an active sensor of this organization with a collector:edge_sync grant that runs the edge_sync tool.").WriteJSON(w)
	case errors.Is(err, edgelink.ErrLimit):
		apierror.Conflict("Edge link limit reached: 5 links per organization and 5 new links per hour.").WriteJSON(w)
	case errors.Is(err, edgelink.ErrStale):
		apierror.Conflict("The edge link changed while this was running. Reload it and try again.").WriteJSON(w)
	case errors.Is(err, edgesync.ErrNoRelease):
		apierror.ServiceUnavailable("This platform release names no sensor image for the install command.").WriteJSON(w)
	case errors.Is(err, edgelink.ErrState):
		apierror.Conflict("The edge link is not in a state that allows this.").WriteJSON(w)
	case errors.Is(err, shared.ErrConflict):
		apierror.Conflict("An edge link with this name exists.").WriteJSON(w)
	case errors.Is(err, edgelink.ErrInvalid), errors.Is(err, shared.ErrValidation):
		apierror.BadRequest("Invalid name or mailbox: the mailbox is a short name (lower-case letters, digits, '_' or '-').").WriteJSON(w)
	case errors.Is(err, edgesync.ErrUnavailable):
		apierror.ServiceUnavailable("Secret encryption is not configured on this server.").WriteJSON(w)
	default:
		apierror.WriteServiceError(w, h.logger, err, "")
	}
}
