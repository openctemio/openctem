package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	assistantapp "github.com/openctemio/openctem/server/internal/app/assistant"
	auditapp "github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// fakeConversations records the caller each call was made for.
type fakeConversations struct {
	callers []assistantapp.Caller
	owner   assistantapp.Caller
	id      string
}

func (f *fakeConversations) List(_ context.Context, c assistantapp.Caller, _ string, _ int) (assistantdom.Page, error) {
	f.callers = append(f.callers, c)
	if c != f.owner {
		return assistantdom.Page{}, nil
	}
	id, _ := shared.IDFromString(f.id)
	return assistantdom.Page{Items: []*assistantdom.Conversation{{ID: id, Title: "mine"}}}, nil
}

func (f *fakeConversations) Delete(_ context.Context, c assistantapp.Caller, id string, _ auditapp.AuditContext) error {
	f.callers = append(f.callers, c)
	if c != f.owner || id != f.id {
		return assistantdom.ErrNotFound
	}
	return nil
}

func (f *fakeConversations) DeleteAll(_ context.Context, c assistantapp.Caller, _ auditapp.AuditContext) (int64, error) {
	f.callers = append(f.callers, c)
	return 0, nil
}

func assistantRequest(method, target, tenantID, userID, provider string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, target, nil)
	ctx := context.WithValue(r.Context(), middleware.TenantIDKey, tenantID)
	ctx = context.WithValue(ctx, middleware.UserIDKey, userID)
	if provider != "" {
		ctx = context.WithValue(ctx, middleware.AuthProviderKey, provider)
	}
	return r.WithContext(ctx)
}

func TestAssistantHandler_OwnConversationsOnly(t *testing.T) {
	tenantA, tenantB := shared.NewID().String(), shared.NewID().String()
	alice, bob := shared.NewID().String(), shared.NewID().String()
	convID := shared.NewID().String()
	fake := &fakeConversations{owner: assistantapp.Caller{TenantID: tenantA, UserID: alice}, id: convID}
	h := NewAssistantHandler(fake, nil)

	t.Run("the caller comes from the session", func(t *testing.T) {
		w := httptest.NewRecorder()
		h.ListConversations(w, assistantRequest(http.MethodGet, "/api/v1/assistant/conversations?user_id="+bob, tenantA, alice, ""))
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
		var out AssistantConversationListResponse
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if len(out.Items) != 1 || fake.callers[len(fake.callers)-1] != fake.owner {
			t.Fatalf("listed for %+v: %+v", fake.callers, out)
		}
	})

	for name, tc := range map[string]struct{ tenant, user string }{
		"another person of the tenant": {tenantA, bob},
		"the same person elsewhere":    {tenantB, alice},
	} {
		t.Run(name+" gets 404 on delete", func(t *testing.T) {
			w := httptest.NewRecorder()
			r := assistantRequest(http.MethodDelete, "/api/v1/assistant/conversations/"+convID, tc.tenant, tc.user, "")
			r.SetPathValue("id", convID)
			h.DeleteConversation(w, r)
			if w.Code != http.StatusNotFound {
				t.Fatalf("status %d", w.Code)
			}
		})
	}

	t.Run("owner deletes", func(t *testing.T) {
		w := httptest.NewRecorder()
		r := assistantRequest(http.MethodDelete, "/api/v1/assistant/conversations/"+convID, tenantA, alice, "")
		r.SetPathValue("id", convID)
		h.DeleteConversation(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("status %d", w.Code)
		}
	})

	t.Run("API keys and MCP connections are refused", func(t *testing.T) {
		for _, p := range []string{middleware.AuthProviderAPIKey, middleware.AuthProviderMCPOAuth} {
			before := len(fake.callers)
			for _, call := range []func(http.ResponseWriter, *http.Request){h.ListConversations, h.DeleteAllConversations, h.DeleteConversation,
				h.Status, h.StartConversation, h.GetConversation, h.Ask, h.CancelAnswer} {
				w := httptest.NewRecorder()
				call(w, assistantRequest(http.MethodGet, "/api/v1/assistant/conversations", tenantA, alice, p))
				if w.Code != http.StatusForbidden {
					t.Fatalf("%s: status %d", p, w.Code)
				}
			}
			if len(fake.callers) != before {
				t.Fatalf("%s reached the store", p)
			}
		}
	})

	t.Run("no person, no conversations", func(t *testing.T) {
		w := httptest.NewRecorder()
		h.ListConversations(w, assistantRequest(http.MethodGet, "/api/v1/assistant/conversations", tenantA, "", ""))
		if w.Code != http.StatusForbidden {
			t.Fatalf("status %d", w.Code)
		}
	})

	t.Run("an invalid limit is refused", func(t *testing.T) {
		w := httptest.NewRecorder()
		h.ListConversations(w, assistantRequest(http.MethodGet, "/api/v1/assistant/conversations?limit=-1", tenantA, alice, ""))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status %d", w.Code)
		}
	})
}
