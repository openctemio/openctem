package handler

// Edge sync uploads (docs/architecture/external-asm-sync.md): the relay
// sensor uploads the sealed objects it fetched for its open edge_sync job,
// one per request, then completes the job through the usual command
// completion. The objects stay opaque until the job completes and the
// platform opens them with the link's keys.

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/openctemio/openctem/server/internal/app/edgesync"
	"github.com/openctemio/openctem/server/pkg/logger"
	protov2 "github.com/openctemio/openctem/server/pkg/sensorproto/v2"
)

// EdgeSyncUploadLimit bounds one uploaded object.
const EdgeSyncUploadLimit = edgesync.MaxUploadBytes

// EdgeSyncUploadHandler serves the relay sensor's object uploads.
type EdgeSyncUploadHandler struct {
	svc    *edgesync.Service
	logger *logger.Logger
}

// NewEdgeSyncUploadHandler creates the handler.
func NewEdgeSyncUploadHandler(svc *edgesync.Service, log *logger.Logger) *EdgeSyncUploadHandler {
	return &EdgeSyncUploadHandler{svc: svc, logger: log.With("handler", "edge_sync_upload")}
}

// Upload stores one sealed object for the calling sensor's open job. The
// sensor must have signed the request with its registered key.
func (h *EdgeSyncUploadHandler) Upload(w http.ResponseWriter, r *http.Request) {
	s := SensorFromContext(r.Context())
	if s == nil {
		protov2.NewProblem(protov2.ProblemUnauthenticated).Write(w)
		return
	}
	if r.ContentLength < 0 {
		protov2.NewProblem(protov2.ProblemLengthRequired).Write(w)
		return
	}
	if r.ContentLength > EdgeSyncUploadLimit {
		protov2.NewProblem(protov2.ProblemContentTooLarge).WithLimit(EdgeSyncUploadLimit).Write(w)
		return
	}
	digest, ok := sha256Digest(r.Header.Get("Content-Digest"))
	if !ok {
		protov2.NewProblem(protov2.ProblemDigestRequired).Write(w)
		return
	}
	body := http.MaxBytesReader(w, r.Body, EdgeSyncUploadLimit)
	err := h.svc.Receive(r.Context(), edgesync.Upload{
		Sensor: s, KeyBound: s.KeyBound() && sensorIdentityFromContext(r.Context()).KeyBound(),
		CommandID: chi.URLParam(r, "command_id"), Kind: chi.URLParam(r, "kind"), Seq: chi.URLParam(r, "seq"),
		Body: body, Size: r.ContentLength, Digest: digest,
	})
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, edgesync.ErrNotOpen):
		protov2.NewProblem(protov2.ProblemCommandNotFound).Write(w)
	case errors.Is(err, edgesync.ErrObjectTooBig):
		protov2.NewProblem(protov2.ProblemContentTooLarge).WithLimit(EdgeSyncUploadLimit).Write(w)
	case errors.Is(err, edgesync.ErrObject):
		protov2.NewProblem(protov2.ProblemInvalidRequest).Write(w)
	default:
		h.logger.Error("edge sync upload failed", "error", logger.SanitizeError(err))
		protov2.NewProblem(protov2.ProblemInternal).Write(w)
	}
}
