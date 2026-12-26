package handler

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/openctemio/openctem/server/internal/app/aiknowledge"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	kdom "github.com/openctemio/openctem/server/pkg/domain/aiknowledge"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// The knowledge workspace (docs/specs/ai-knowledge-workspace.md).

const (
	aiKnowledgeDraftChangedCode apierror.Code = "AI_KNOWLEDGE_DRAFT_CHANGED"
	aiKnowledgeTextChangedCode  apierror.Code = "AI_KNOWLEDGE_TEXT_CHANGED"
	aiKnowledgeDraftHiddenCode  apierror.Code = "AI_KNOWLEDGE_DRAFT_HIDDEN"
	aiKnowledgeNameTakenCode    apierror.Code = "AI_KNOWLEDGE_NAME_TAKEN"
	aiKnowledgeFolderOffCode    apierror.Code = "AI_KNOWLEDGE_FOLDER_OFF"
	aiKnowledgeNotTextCode      apierror.Code = "AI_KNOWLEDGE_NOT_TEXT"
)

// AIKnowledgePerson is a member of the organization. Name is empty for
// somebody who has left it.
type AIKnowledgePerson struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AIKnowledgeVersionResponse is one version of a file, without its text.
type AIKnowledgeVersionResponse struct {
	AIKnowledgeDocumentResponse
	Author         *AIKnowledgePerson `json:"author,omitempty"`
	Decider        *AIKnowledgePerson `json:"decider,omitempty"`
	RejectedReason string             `json:"rejected_reason,omitempty"`
}

// AIKnowledgeDraftResponse is a file's draft. When hidden, only who works on
// it and since when is told.
type AIKnowledgeDraftResponse struct {
	Hidden    bool               `json:"hidden"`
	Mine      bool               `json:"mine"`
	Revision  int                `json:"revision,omitempty"`
	Title     string             `json:"title,omitempty"`
	Bytes     int                `json:"bytes,omitempty"`
	UpdatedBy *AIKnowledgePerson `json:"updated_by,omitempty"`
	UpdatedAt time.Time          `json:"updated_at"`
	// Text comes with one file, not with the list.
	Text *string `json:"text,omitempty"`
}

// AIKnowledgeFileResponse is a file with its state.
type AIKnowledgeFileResponse struct {
	ID       string                      `json:"id"`
	SourceID string                      `json:"source_id"`
	Title    string                      `json:"title"`
	InUse    *AIKnowledgeVersionResponse `json:"in_use,omitempty"`
	Waiting  *AIKnowledgeVersionResponse `json:"waiting,omitempty"`
	Rejected *AIKnowledgeVersionResponse `json:"rejected,omitempty"`
	Draft    *AIKnowledgeDraftResponse   `json:"draft,omitempty"`
	// CanApprove: a version waits and this person may approve it.
	CanApprove bool `json:"can_approve"`
}

// AIKnowledgeFileListResponse lists files.
type AIKnowledgeFileListResponse struct {
	Data []AIKnowledgeFileResponse `json:"data"`
	// MaxBytes is the size limit of one file.
	MaxBytes int `json:"max_bytes"`
}

// AIKnowledgeFileDetailResponse is a file with its history.
type AIKnowledgeFileDetailResponse struct {
	AIKnowledgeFileResponse
	Versions []AIKnowledgeVersionResponse `json:"versions"`
}

// AIKnowledgeVersionTextResponse is the text of one version. Rebuilt: only
// its sections were kept, so spacing may differ from what was written.
type AIKnowledgeVersionTextResponse struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Title   string `json:"title"`
	Text    string `json:"text"`
	Rebuilt bool   `json:"rebuilt"`
	// Digest covers the folder, the name and the text. An approval names it.
	Digest string `json:"digest"`
	// Altered: the text is not the one that was approved, so AI agents get
	// nothing of it.
	Altered bool `json:"altered"`
}

// AIKnowledgeSavedDraftResponse is a saved draft. SecretLine names a line
// that seems to hold a credential: the draft cannot be sent until it is gone.
type AIKnowledgeSavedDraftResponse struct {
	FileID            string `json:"file_id"`
	Revision          int    `json:"revision"`
	Bytes             int    `json:"bytes"`
	SecretLine        int    `json:"secret_line,omitempty"`
	RemovedCharacters int    `json:"removed_characters,omitempty"`
}

// AIKnowledgeReadersResponse lists the AI agents that retrieve from a folder.
type AIKnowledgeReadersResponse struct {
	Data []AIKnowledgePerson `json:"data"`
}

// CreateAIKnowledgeFileRequest starts a file as a draft.
type CreateAIKnowledgeFileRequest struct {
	SourceID string `json:"source_id"`
	Title    string `json:"title"`
	Text     string `json:"text"`
}

// SaveAIKnowledgeDraftRequest saves a draft at the revision it was opened at
// (0: the file has no draft yet).
type SaveAIKnowledgeDraftRequest struct {
	Revision int    `json:"revision"`
	Title    string `json:"title"`
	Text     string `json:"text"`
}

// AIKnowledgeDraftRevisionRequest names the draft a person looked at.
type AIKnowledgeDraftRevisionRequest struct {
	Revision int `json:"revision"`
}

// RenameAIKnowledgeFileRequest gives a file a new name in its draft.
type RenameAIKnowledgeFileRequest struct {
	Title    string `json:"title"`
	Revision int    `json:"revision"`
}

// MoveAIKnowledgeFileRequest names the folder to move to.
type MoveAIKnowledgeFileRequest struct {
	SourceID string `json:"source_id"`
}

// RestoreAIKnowledgeFileRequest names the version to copy into the draft.
type RestoreAIKnowledgeFileRequest struct {
	VersionID string `json:"version_id"`
	Revision  int    `json:"revision"`
}

// ApproveAIKnowledgeFileRequest approves the version the person looked at.
type ApproveAIKnowledgeFileRequest struct {
	VersionID string `json:"version_id"`
	// Digest is the one that came with the text the person read.
	Digest                string `json:"digest"`
	AcknowledgeQuarantine bool   `json:"acknowledge_quarantine"`
}

// RejectAIKnowledgeFileRequest rejects the version the person looked at.
type RejectAIKnowledgeFileRequest struct {
	VersionID string `json:"version_id"`
	Reason    string `json:"reason"`
}

func knowledgePerson(names map[shared.ID]string, id *shared.ID) *AIKnowledgePerson {
	if id == nil {
		return nil
	}
	return &AIKnowledgePerson{ID: id.String(), Name: names[*id]}
}

func toKnowledgeVersion(d *kdom.Document, names map[shared.ID]string) *AIKnowledgeVersionResponse {
	if d == nil {
		return nil
	}
	return &AIKnowledgeVersionResponse{AIKnowledgeDocumentResponse: toKnowledgeDocument(d), Author: knowledgePerson(names, d.CreatedBy),
		Decider: knowledgePerson(names, d.DecidedBy), RejectedReason: d.RejectedReason}
}

func toKnowledgeFile(f *aiknowledge.File, names map[shared.ID]string) AIKnowledgeFileResponse {
	out := AIKnowledgeFileResponse{ID: f.ID.String(), SourceID: f.SourceID.String(), Title: f.Title, InUse: toKnowledgeVersion(f.InUse, names),
		Waiting: toKnowledgeVersion(f.Waiting, names), Rejected: toKnowledgeVersion(f.Rejected, names), CanApprove: f.CanApprove}
	if d := f.Draft; d != nil {
		out.Draft = &AIKnowledgeDraftResponse{Hidden: d.Hidden, Mine: d.Mine, Revision: d.Revision, Title: d.Title, Bytes: d.Bytes,
			UpdatedBy: knowledgePerson(names, d.UpdatedBy), UpdatedAt: d.UpdatedAt}
	}
	return out
}

func toSavedDraft(d *aiknowledge.SavedDraft) AIKnowledgeSavedDraftResponse {
	out := AIKnowledgeSavedDraftResponse{FileID: d.FileID.String(), Revision: d.Revision, Bytes: d.Bytes, RemovedCharacters: d.Removed}
	if d.Secret != nil {
		out.SecretLine = d.Secret.Line
	}
	return out
}

// decodeKnowledgeText reads a body that carries a document. Bytes that are
// not UTF-8 are refused: decoding would replace them without a word.
func decodeKnowledgeText(w http.ResponseWriter, r *http.Request, v any) bool {
	// JSON escaping can grow text; the service enforces the real limit.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 3*kdom.MaxDocumentBytes))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		apierror.New(http.StatusBadRequest, aiKnowledgeTooLargeCode, knowledgeTooLarge).WriteJSON(w)
		return false
	case err != nil:
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	case !utf8.Valid(body):
		apierror.New(http.StatusBadRequest, aiKnowledgeNotTextCode, "The file is not UTF-8 text. Save it as UTF-8 and add it again.").WriteJSON(w)
		return false
	}
	if err := json.Unmarshal(body, v); err != nil {
		apierror.BadRequest("Invalid request body").WriteJSON(w)
		return false
	}
	return true
}

// failFile answers a workspace error; a draft that changed says who saved it.
func (h *AIKnowledgeHandler) failFile(w http.ResponseWriter, r *http.Request, a aiknowledge.Actor, fileID shared.ID, err error) {
	if errors.Is(err, kdom.ErrTextChanged) {
		e := apierror.New(http.StatusConflict, aiKnowledgeTextChangedCode, "The text changed while you were reading. Read the new text, then decide.")
		f, ferr := h.svc.GetFile(r.Context(), aiknowledge.Viewer{Actor: a, Manage: true}, fileID)
		if ferr == nil && f.Waiting != nil {
			e = e.WithDetails(map[string]any{"version_id": f.Waiting.ID.String()})
		}
		e.WriteJSON(w)
		return
	}
	if !errors.Is(err, kdom.ErrDraftChanged) {
		h.fail(w, err)
		return
	}
	e := apierror.New(http.StatusConflict, aiKnowledgeDraftChangedCode, "Somebody saved this draft after you opened it.")
	f, ferr := h.svc.GetFile(r.Context(), aiknowledge.Viewer{Actor: a, Manage: true}, fileID)
	if ferr == nil && f.Draft != nil {
		d := toKnowledgeFile(f.File, f.Names).Draft
		e = e.WithDetails(map[string]any{"revision": d.Revision, "updated_by": d.UpdatedBy, "updated_at": d.UpdatedAt})
	}
	e.WriteJSON(w)
}

func (h *AIKnowledgeHandler) viewer(w http.ResponseWriter, r *http.Request) (aiknowledge.Viewer, bool) {
	a, _, ok := h.actor(w, r)
	return aiknowledge.Viewer{Actor: a, Manage: middleware.HasPermission(r.Context(), permission.AIKnowledgeManage.String())}, ok
}

// change reads who makes a change to which file.
func (h *AIKnowledgeHandler) change(w http.ResponseWriter, r *http.Request) (aiknowledge.Actor, auditapp.AuditContext, shared.ID, bool) {
	a, actx, ok := h.actor(w, r)
	if !ok {
		return a, actx, shared.ID{}, false
	}
	id, ok := aiPathID(w, r, "id")
	return a, actx, id, ok
}

func knowledgeBodyID(w http.ResponseWriter, value, message string) (shared.ID, bool) {
	id, err := shared.IDFromString(value)
	if err != nil {
		apierror.BadRequest(message).WriteJSON(w)
		return id, false
	}
	return id, true
}

// ListFiles handles GET /api/v1/ai/knowledge/files.
//
// @Summary      List AI knowledge files
// @Description  Every document the caller may see with its state: in use, waiting, rejected, draft. Without ai_knowledge:manage: documents in use, in folders for the organization or the caller's teams. A draft the caller may not open says who works on it and nothing else, and q never matches it.
// @Tags         AI
// @Produce      json
// @Param        q query string false "Part of a name or of the text"
// @Success      200  {object}  AIKnowledgeFileListResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files [get]
func (h *AIKnowledgeHandler) ListFiles(w http.ResponseWriter, r *http.Request) {
	v, ok := h.viewer(w, r)
	if !ok {
		return
	}
	tree, err := h.svc.ListFiles(r.Context(), v, r.URL.Query().Get("q"))
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIKnowledgeFileListResponse{Data: make([]AIKnowledgeFileResponse, 0, len(tree.Files)), MaxBytes: kdom.MaxDocumentBytes}
	for _, f := range tree.Files {
		out.Data = append(out.Data, toKnowledgeFile(f, tree.Names))
	}
	writeAIJSON(w, http.StatusOK, out)
}

// GetFile handles GET /api/v1/ai/knowledge/files/{id}.
//
// @Summary      Get an AI knowledge file
// @Description  The file with its versions, and the draft's text when the caller may open it.
// @Tags         AI
// @Produce      json
// @Param        id path string true "File ID"
// @Success      200  {object}  AIKnowledgeFileDetailResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id} [get]
func (h *AIKnowledgeHandler) GetFile(w http.ResponseWriter, r *http.Request) {
	v, ok := h.viewer(w, r)
	if !ok {
		return
	}
	id, ok := aiPathID(w, r, "id")
	if !ok {
		return
	}
	h.writeFile(w, r, v, id, http.StatusOK)
}

func (h *AIKnowledgeHandler) writeFile(w http.ResponseWriter, r *http.Request, v aiknowledge.Viewer, id shared.ID, status int) {
	f, err := h.svc.GetFile(r.Context(), v, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIKnowledgeFileDetailResponse{AIKnowledgeFileResponse: toKnowledgeFile(f.File, f.Names),
		Versions: make([]AIKnowledgeVersionResponse, 0, len(f.Versions))}
	if out.Draft != nil && !out.Draft.Hidden {
		out.Draft.Text = &f.DraftText
	}
	for _, d := range f.Versions {
		out.Versions = append(out.Versions, *toKnowledgeVersion(d, f.Names))
	}
	writeAIJSON(w, status, out)
}

// GetFileVersion handles GET /api/v1/ai/knowledge/files/{id}/versions/{version_id}.
//
// @Summary      Read one version of an AI knowledge file
// @Description  The text as written. A version stored before the text was kept is rebuilt from its sections (rebuilt).
// @Tags         AI
// @Produce      json
// @Param        id path string true "File ID"
// @Param        version_id path string true "Version ID"
// @Success      200  {object}  AIKnowledgeVersionTextResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/versions/{version_id} [get]
func (h *AIKnowledgeHandler) GetFileVersion(w http.ResponseWriter, r *http.Request) {
	v, ok := h.viewer(w, r)
	if !ok {
		return
	}
	id, ok := aiPathID(w, r, "id")
	if !ok {
		return
	}
	versionID, ok := aiPathID(w, r, "version_id")
	if !ok {
		return
	}
	t, err := h.svc.ReadVersion(r.Context(), v, id, versionID)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeAIJSON(w, http.StatusOK, AIKnowledgeVersionTextResponse{ID: t.Document.ID.String(), Version: t.Document.Version,
		Title: t.Document.Title, Text: t.Text, Rebuilt: t.Rebuilt, Digest: t.Digest, Altered: t.Altered})
}

// CreateFile handles POST /api/v1/ai/knowledge/files.
//
// @Summary      Start an AI knowledge file
// @Description  A new document as a draft. No AI agent reads it until it is sent and approved.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        body body CreateAIKnowledgeFileRequest true "File"
// @Success      201  {object}  AIKnowledgeSavedDraftResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files [post]
func (h *AIKnowledgeHandler) CreateFile(w http.ResponseWriter, r *http.Request) {
	a, actx, ok := h.actor(w, r)
	if !ok {
		return
	}
	var req CreateAIKnowledgeFileRequest
	if !decodeKnowledgeText(w, r, &req) {
		return
	}
	sourceID, ok := knowledgeBodyID(w, req.SourceID, "Invalid folder id")
	if !ok {
		return
	}
	d, err := h.svc.CreateFile(r.Context(), a, sourceID, req.Title, req.Text, actx)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeAIJSON(w, http.StatusCreated, toSavedDraft(d))
}

// DeleteFile handles DELETE /api/v1/ai/knowledge/files/{id}.
//
// @Summary      Delete an AI knowledge file
// @Description  Deletes every version and the draft.
// @Tags         AI
// @Param        id path string true "File ID"
// @Success      204
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id} [delete]
func (h *AIKnowledgeHandler) DeleteFile(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	if err := h.svc.DeleteFile(r.Context(), a, id, actx); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SaveDraft handles PUT /api/v1/ai/knowledge/files/{id}/draft.
//
// @Summary      Save the draft of an AI knowledge file
// @Description  States the revision it was opened at (0: no draft yet). When somebody saved in between: 409 AI_KNOWLEDGE_DRAFT_CHANGED with who and when, and nothing is overwritten.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "File ID"
// @Param        body body SaveAIKnowledgeDraftRequest true "Draft"
// @Success      200  {object}  AIKnowledgeSavedDraftResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/draft [put]
func (h *AIKnowledgeHandler) SaveDraft(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	var req SaveAIKnowledgeDraftRequest
	if !decodeKnowledgeText(w, r, &req) {
		return
	}
	d, err := h.svc.SaveDraft(r.Context(), a, id, aiknowledge.SaveDraftInput{Revision: req.Revision, Title: req.Title, Text: req.Text}, actx)
	h.writeSaved(w, r, a, id, d, err)
}

func (h *AIKnowledgeHandler) writeSaved(w http.ResponseWriter, r *http.Request, a aiknowledge.Actor, id shared.ID,
	d *aiknowledge.SavedDraft, err error,
) {
	if err != nil {
		h.failFile(w, r, a, id, err)
		return
	}
	writeAIJSON(w, http.StatusOK, toSavedDraft(d))
}

// DiscardDraft handles DELETE /api/v1/ai/knowledge/files/{id}/draft.
//
// @Summary      Discard the draft of an AI knowledge file
// @Tags         AI
// @Param        id path string true "File ID"
// @Param        revision query int true "The revision the caller saw"
// @Success      204
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/draft [delete]
func (h *AIKnowledgeHandler) DiscardDraft(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	rev, err := strconv.Atoi(r.URL.Query().Get("revision"))
	if err != nil {
		apierror.BadRequest("Name the revision of the draft").WriteJSON(w)
		return
	}
	if err := h.svc.DiscardDraft(r.Context(), a, id, rev, actx); err != nil {
		h.failFile(w, r, a, id, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// SendFile handles POST /api/v1/ai/knowledge/files/{id}/send.
//
// @Summary      Send the draft of an AI knowledge file for approval
// @Description  The draft becomes the next version and waits; the version in use keeps serving. A draft that holds a credential is refused.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "File ID"
// @Param        body body AIKnowledgeDraftRevisionRequest true "Revision"
// @Success      200  {object}  AIKnowledgeFileDetailResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/send [post]
func (h *AIKnowledgeHandler) SendFile(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	var req AIKnowledgeDraftRevisionRequest
	if !decodeKnowledgeBody(w, r, 4<<10, &req) {
		return
	}
	_, err := h.svc.Send(r.Context(), a, id, req.Revision, actx)
	h.writeChanged(w, r, a, id, err)
}

func (h *AIKnowledgeHandler) writeChanged(w http.ResponseWriter, r *http.Request, a aiknowledge.Actor, id shared.ID, err error) {
	if err != nil {
		h.failFile(w, r, a, id, err)
		return
	}
	h.writeFile(w, r, aiknowledge.Viewer{Actor: a, Manage: true}, id, http.StatusOK)
}

// RenameFile handles POST /api/v1/ai/knowledge/files/{id}/rename.
//
// @Summary      Rename an AI knowledge file
// @Description  The name is part of what AI agents read: the new one goes into the draft and is approved with it.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "File ID"
// @Param        body body RenameAIKnowledgeFileRequest true "Name"
// @Success      200  {object}  AIKnowledgeSavedDraftResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/rename [post]
func (h *AIKnowledgeHandler) RenameFile(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	var req RenameAIKnowledgeFileRequest
	if !decodeKnowledgeBody(w, r, 4<<10, &req) {
		return
	}
	d, err := h.svc.Rename(r.Context(), a, id, req.Title, req.Revision, actx)
	h.writeSaved(w, r, a, id, d, err)
}

// MoveFile handles POST /api/v1/ai/knowledge/files/{id}/move.
//
// @Summary      Move an AI knowledge file to another folder
// @Description  The folder decides who may read a file, so its text waits for approval again; until then no AI agent reads it.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "File ID"
// @Param        body body MoveAIKnowledgeFileRequest true "Folder"
// @Success      200  {object}  AIKnowledgeFileDetailResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/move [post]
func (h *AIKnowledgeHandler) MoveFile(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	var req MoveAIKnowledgeFileRequest
	if !decodeKnowledgeBody(w, r, 4<<10, &req) {
		return
	}
	to, ok := knowledgeBodyID(w, req.SourceID, "Invalid folder id")
	if !ok {
		return
	}
	h.writeChanged(w, r, a, id, h.svc.Move(r.Context(), a, id, to, actx))
}

// RestoreFile handles POST /api/v1/ai/knowledge/files/{id}/restore.
//
// @Summary      Restore an old version of an AI knowledge file as its draft
// @Description  The version in use does not change. An open draft is replaced only when its revision is named.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "File ID"
// @Param        body body RestoreAIKnowledgeFileRequest true "Version"
// @Success      200  {object}  AIKnowledgeSavedDraftResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/restore [post]
func (h *AIKnowledgeHandler) RestoreFile(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	var req RestoreAIKnowledgeFileRequest
	if !decodeKnowledgeBody(w, r, 4<<10, &req) {
		return
	}
	versionID, ok := knowledgeBodyID(w, req.VersionID, "Invalid version id")
	if !ok {
		return
	}
	d, err := h.svc.Restore(r.Context(), a, id, versionID, req.Revision, actx)
	h.writeSaved(w, r, a, id, d, err)
}

// ApproveFile handles POST /api/v1/ai/knowledge/files/{id}/approve.
//
// @Summary      Approve one AI knowledge file
// @Description  Approves exactly the text the person read: version_id and digest come from reading the version. When folder, name or text differ by now: 409 AI_KNOWLEDGE_TEXT_CHANGED with the version that waits, and nothing is approved. A waiting folder is approved with it. Where the organization asks a second person, nobody who wrote in the version, or moved the file, may approve it. Text held back needs acknowledge_quarantine.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "File ID"
// @Param        body body ApproveAIKnowledgeFileRequest true "Version"
// @Success      200  {object}  AIKnowledgeFileDetailResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/approve [post]
func (h *AIKnowledgeHandler) ApproveFile(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	var req ApproveAIKnowledgeFileRequest
	if !decodeKnowledgeBody(w, r, 4<<10, &req) {
		return
	}
	versionID, ok := knowledgeBodyID(w, req.VersionID, "Invalid version id")
	if !ok {
		return
	}
	h.writeChanged(w, r, a, id, h.svc.ApproveFile(r.Context(), a, id, versionID, req.Digest, req.AcknowledgeQuarantine, actx))
}

// RejectFile handles POST /api/v1/ai/knowledge/files/{id}/reject.
//
// @Summary      Reject one AI knowledge file
// @Description  Rejects exactly the version named and keeps the reason for its writers. The version in use keeps serving.
// @Tags         AI
// @Accept       json
// @Produce      json
// @Param        id path string true "File ID"
// @Param        body body RejectAIKnowledgeFileRequest true "Version and reason"
// @Success      200  {object}  AIKnowledgeFileDetailResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/files/{id}/reject [post]
func (h *AIKnowledgeHandler) RejectFile(w http.ResponseWriter, r *http.Request) {
	a, actx, id, ok := h.change(w, r)
	if !ok {
		return
	}
	var req RejectAIKnowledgeFileRequest
	if !decodeKnowledgeBody(w, r, 4<<10, &req) {
		return
	}
	versionID, ok := knowledgeBodyID(w, req.VersionID, "Invalid version id")
	if !ok {
		return
	}
	h.writeChanged(w, r, a, id, h.svc.RejectFile(r.Context(), a, id, versionID, req.Reason, actx))
}

// ListReaders handles GET /api/v1/ai/knowledge/sources/{id}/readers.
//
// @Summary      List the AI agents that read a knowledge folder
// @Description  Active AI agents whose data class and teams let them retrieve from the folder, by the rules retrieval uses.
// @Tags         AI
// @Produce      json
// @Param        id path string true "Source ID"
// @Success      200  {object}  AIKnowledgeReadersResponse
// @Security     BearerAuth
// @Router       /ai/knowledge/sources/{id}/readers [get]
func (h *AIKnowledgeHandler) ListReaders(w http.ResponseWriter, r *http.Request) {
	v, ok := h.viewer(w, r)
	if !ok {
		return
	}
	id, ok := aiPathID(w, r, "id")
	if !ok {
		return
	}
	list, err := h.svc.Readers(r.Context(), v, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AIKnowledgeReadersResponse{Data: make([]AIKnowledgePerson, 0, len(list))}
	for _, x := range list {
		out.Data = append(out.Data, AIKnowledgePerson{ID: x.ID.String(), Name: x.Name})
	}
	writeAIJSON(w, http.StatusOK, out)
}
