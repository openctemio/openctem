package handler

// The in-product assistant's conversations (docs/architecture/ai-assistant.md).
//
// Security model: the tenant and the person come from the session only; a
// person reaches only their own conversations (another person's id, an
// administrator's included, answers 404). Only a person's own session may
// call these routes: an API key or an MCP connection is refused, since the
// conversations are the person's private record of what they asked.

import (
	"context"
	"net/http"
	"time"

	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// AssistantConversations is the conversation store (*assistant.ConversationService).
type AssistantConversations interface {
	List(ctx context.Context, c assistantapp.Caller, cursor string, limit int) (assistantdom.Page, error)
	Delete(ctx context.Context, c assistantapp.Caller, id string, actx auditapp.AuditContext) error
	DeleteAll(ctx context.Context, c assistantapp.Caller, actx auditapp.AuditContext) (int64, error)
}

// AssistantHandler serves the person's own assistant conversations.
type AssistantHandler struct {
	conversations AssistantConversations
	// answers, mcp and router serve questions (SetAnswers); nil: only the
	// stored conversations are served.
	answers AssistantAnswers
	mcp     *MCPHandler
	router  func() http.Handler
	logger  *logger.Logger
}

// NewAssistantHandler creates the handler.
func NewAssistantHandler(c AssistantConversations, log *logger.Logger) *AssistantHandler {
	if log == nil {
		log = logger.NewNop()
	}
	return &AssistantHandler{conversations: c, logger: log}
}

// AssistantConversationResponse is one conversation in the list.
type AssistantConversationResponse struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// AssistantConversationListResponse is a page of conversations.
type AssistantConversationListResponse struct {
	Items      []AssistantConversationResponse `json:"items"`
	NextCursor string                          `json:"next_cursor,omitempty"`
}

// AssistantDeleteAllResponse says how many conversations were deleted.
type AssistantDeleteAllResponse struct {
	Deleted int64 `json:"deleted"`
}

// caller returns the session's person, refusing a delegated credential.
func (h *AssistantHandler) caller(w http.ResponseWriter, r *http.Request) (assistantapp.Caller, bool) {
	ctx := r.Context()
	c := assistantapp.Caller{TenantID: middleware.GetTenantID(ctx), UserID: middleware.GetUserID(ctx)}
	if middleware.IsDelegatedCredential(ctx) || c.TenantID == "" || c.UserID == "" {
		apierror.Forbidden("The assistant is available only in your own signed-in session.").WriteJSON(w)
		return assistantapp.Caller{}, false
	}
	return c, true
}

func (h *AssistantHandler) actx(r *http.Request) auditapp.AuditContext {
	ctx := r.Context()
	actx := auditapp.AuditContext{
		ActorID: middleware.GetUserID(ctx), ActorIP: getClientIP(r), UserAgent: r.UserAgent(), RequestID: middleware.GetRequestID(ctx),
	}
	if lu := middleware.GetLocalUser(ctx); lu != nil {
		actx.ActorEmail = lu.Email()
	}
	return actx
}

func (h *AssistantHandler) fail(w http.ResponseWriter, err error) {
	apierror.WriteServiceError(w, h.logger, err, "Conversation")
}

// ListConversations handles GET /api/v1/assistant/conversations
// @Summary      List my assistant conversations
// @Description  The signed-in person's own conversations with the in-product assistant, newest first, cursor paged (limit 1 to 100, default 20). Never another person's.
// @Tags         Assistant
// @Produce      json
// @Security     BearerAuth
// @Param        cursor query string false "next_cursor of the previous page"
// @Param        limit  query int    false "page size (1-100)"
// @Success      200  {object}  AssistantConversationListResponse
// @Router       /assistant/conversations [get]
func (h *AssistantHandler) ListConversations(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	limit, ok := listLimit(w, r, 20, assistantdom.MaxListLimit)
	if !ok {
		return
	}
	page, err := h.conversations.List(r.Context(), c, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := AssistantConversationListResponse{Items: make([]AssistantConversationResponse, 0, len(page.Items)), NextCursor: page.Next}
	for _, cv := range page.Items {
		out.Items = append(out.Items, AssistantConversationResponse{
			ID: cv.ID.String(), Title: cv.Title, CreatedAt: cv.CreatedAt, UpdatedAt: cv.UpdatedAt, ExpiresAt: cv.ExpiresAt,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// DeleteConversation handles DELETE /api/v1/assistant/conversations/{id}
// @Summary      Delete one of my assistant conversations
// @Description  Deletes the conversation and its messages. Another person's conversation answers 404.
// @Tags         Assistant
// @Security     BearerAuth
// @Param        id path string true "Conversation id"
// @Success      204
// @Failure      404  {object}  apierror.Error
// @Router       /assistant/conversations/{id} [delete]
func (h *AssistantHandler) DeleteConversation(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	if err := h.conversations.Delete(r.Context(), c, r.PathValue("id"), h.actx(r)); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// DeleteAllConversations handles DELETE /api/v1/assistant/conversations
// @Summary      Delete all my assistant conversations
// @Description  Deletes every conversation of the signed-in person in this organization.
// @Tags         Assistant
// @Produce      json
// @Security     BearerAuth
// @Success      200  {object}  AssistantDeleteAllResponse
// @Router       /assistant/conversations [delete]
func (h *AssistantHandler) DeleteAllConversations(w http.ResponseWriter, r *http.Request) {
	c, ok := h.caller(w, r)
	if !ok {
		return
	}
	n, err := h.conversations.DeleteAll(r.Context(), c, h.actx(r))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, AssistantDeleteAllResponse{Deleted: n})
}
