package routes

// Only a signed-in person asks an AI agent for an analysis. The run is bounded
// by what that person may do, not by the scopes of a key or a connection, so
// neither may start one (docs/architecture/ai-analysis.md, "A run a person
// asked for"). Whoever opens the route to them has to bound the run by the
// credential's own scopes first.

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/jwt"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// connectionOf accepts every access token as p.
type connectionOf struct{ p *mcpoauthapp.Principal }

func (c *connectionOf) AuthenticateAccessToken(context.Context, string, string, *shared.ID, mcpoauthapp.DPoPRequest) (*mcpoauthapp.Principal, error) {
	return c.p, nil
}

func TestAIAsker_OnlyASignedInPerson_DB(t *testing.T) {
	conn := &connectionOf{}
	h := newKeyRESTHarness(t, func(hs *Handlers) {
		// Without an executor: a request that reaches the handler gets its 503.
		hs.AIAnalysis = handler.NewAIAnalysisHandler(nil, logger.NewNop())
		hs.MCPAuth = middleware.MCPCredentialAuth(hs.MCPAuth, conn, nil, logger.NewNop())
	})
	org := h.tenant(`{}`)
	person := h.member(org, "admin")
	analyze := "/api/v1/findings/" + uuid.NewString() + "/ai/analyze"
	rights := []string{"findings:read", "findings:comment", "findings:status", "ai_triage:read", "ai_triage:trigger"}

	tok, err := h.gen.GenerateTenantScopedAccessToken(person, "a@it.test", "Admin", uuid.NewString(),
		jwt.TenantMembership{TenantID: org, Role: "admin"}, true, 0, "password")
	if err != nil {
		t.Fatal(err)
	}
	session := map[string]string{"Authorization": "Bearer " + tok.AccessToken}
	if code, body := h.do(keyReq{method: http.MethodPost, path: analyze, headers: session}); code != http.StatusServiceUnavailable ||
		!strings.Contains(body, "AI analysis is not available") {
		t.Fatalf("a signed-in person did not reach the handler: %d %s", code, body)
	}

	t.Run("an API key, whatever its scopes", func(t *testing.T) {
		key, _ := h.mintLegacy(org, person, 0, rights...)
		for _, headers := range []map[string]string{{"Authorization": "Bearer " + key}, {"X-API-Key": key}} {
			if code, body := h.do(keyReq{method: http.MethodPost, path: analyze, headers: headers}); code != http.StatusForbidden ||
				!strings.Contains(body, "API keys are read-only") {
				t.Errorf("%d %s, want 403 read-only", code, body)
			}
		}
	})
	t.Run("no new key gets the scope", func(t *testing.T) {
		_, err := h.keys.Create(context.Background(), apikey.CreateInput{TenantID: org, UserID: person, Name: "ask",
			Scopes: []string{"findings:read", permission.AITriageTrigger.String()}, ExpiresInDays: 90})
		if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "is not a read scope") {
			t.Errorf("%v, want the scope refused", err)
		}
	})
	t.Run("an MCP connection", func(t *testing.T) {
		conn.p = &mcpoauthapp.Principal{GrantID: uuid.NewString(), TenantID: org, UserID: person, ClientName: "client", Permissions: rights}
		headers := map[string]string{"Authorization": "Bearer " + mcpoauth.AccessTokenPrefix + "connection"}
		// The same token is good on the MCP endpoint.
		if code, body := h.do(keyReq{method: http.MethodPost, path: "/api/v1/mcp", headers: headers}); code == http.StatusUnauthorized || code == http.StatusForbidden {
			t.Fatalf("the token does not work on the MCP endpoint: %d %s", code, body)
		}
		if code, body := h.do(keyReq{method: http.MethodPost, path: analyze, headers: headers}); code != http.StatusUnauthorized {
			t.Errorf("%d %s, want 401", code, body)
		}
		if scopes := mcpoauth.ScopesFor(permission.AITriageTrigger.String()); len(scopes) != 0 {
			t.Errorf("the MCP scopes %v cover asking an AI agent", scopes)
		}
	})
}
