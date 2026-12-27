package handler

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/openctemio/openctem/server/internal/app/skillpack"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/user"
	"github.com/openctemio/openctem/server/pkg/version"
)

// The skills for an application that has none installed, and what a connection
// is connected to. Requirements: docs/specs/agent-skills.md.

// mcpGuideResult is the one result that skips the result guard (execTool): its
// text was compiled into the server, and skillpack.Text cannot be filled from
// anywhere else. Name and Version come from the same package.
type mcpGuideResult struct {
	Name    string         `json:"name"`
	Version string         `json:"version"`
	Guide   skillpack.Text `json:"guide"`
}

// trustedGuide reports whether result is a guide of the embedded package.
func trustedGuide(result any) bool {
	g, ok := result.(mcpGuideResult)
	if !ok {
		return false
	}
	s, ok := skillpack.Default.Find(g.Name)
	return ok && g == guideResult(s)
}

func guideResult(s skillpack.Skill) mcpGuideResult {
	return mcpGuideResult{Name: s.Name, Version: s.Version, Guide: s.Guide}
}

// mcpOrganizationReader and mcpPersonReader name the organization and the
// person of a connection (*tenant.TenantService, *tenant.UserService).
type mcpOrganizationReader interface {
	GetTenant(ctx context.Context, tenantID string) (*tenant.Tenant, error)
}

type mcpPersonReader interface {
	GetProfile(ctx context.Context, userID string) (*user.User, error)
}

// SetIdentity lets about_connection name the organization and the person.
func (h *MCPHandler) SetIdentity(o mcpOrganizationReader, p mcpPersonReader) {
	h.organizations, h.people = o, p
}

// guideSchema is the input schema of get_guide: a name out of ours.
func guideSchema() json.RawMessage {
	type field struct {
		Type        string   `json:"type"`
		Enum        []string `json:"enum"`
		Description string   `json:"description"`
	}
	type fields struct {
		Name field `json:"name"`
	}
	name := field{Type: "string", Description: "the guide to read; leave it out for the list"}
	for _, s := range skillpack.Default.Skills {
		name.Enum = append(name.Enum, s.Name)
	}
	schema, err := json.Marshal(struct {
		Type       string `json:"type"`
		Properties fields `json:"properties"`
	}{Type: "object", Properties: fields{Name: name}})
	if err != nil {
		panic(err) // strings always encode
	}
	return schema
}

// buildGuideTools are the tools without a permission: every connection may
// know how to use this server and what it is connected to.
func (h *MCPHandler) buildGuideTools() []mcpTool {
	return []mcpTool{
		{
			Name: "get_guide",
			Description: "How to do a common job with these tools: what needs me today, do we have this CVE. Read the guide " +
				"before the job unless the skill of the same name is installed. Without name it lists the guides. The text " +
				"belongs to " + brand.Name() + " and is the same for every organization.",
			InputSchema: guideSchema(),
			call:        h.toolGetGuide,
		},
		{
			Name: "about_connection",
			Description: "Which organization and person this connection works for, how it signed in, and the version of the " +
				"server. Ask it when several " + brand.Name() + " connections exist, or before saying whose data an answer is " +
				"about." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			call:        h.toolAboutConnection,
		},
	}
}

func (h *MCPHandler) toolGetGuide(_ context.Context, _ string, raw json.RawMessage) (any, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Name == "" {
		return map[string]any{"guides": skillpack.Default.Skills}, nil
	}
	s, ok := skillpack.Default.Find(a.Name)
	if !ok {
		return nil, toolInputError{"no guide of that name; call get_guide without name for the list"}
	}
	return guideResult(s), nil
}

func (h *MCPHandler) toolAboutConnection(ctx context.Context, tenantID string, raw json.RawMessage) (any, error) {
	if err := parseToolArgs(raw, &struct{}{}); err != nil {
		return nil, err
	}
	if h.organizations == nil || h.people == nil {
		return nil, errors.New("about_connection: no identity readers")
	}
	org, err := h.organizations.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	names := map[string]any{"organization": org.Name()} //nolint:goconst // a field of the answer, not a scope
	if id := actingUser(ctx); id != "" {
		person, err := h.people.GetProfile(ctx, id)
		if err != nil {
			return nil, err
		}
		names["person"] = person.Name()
	}
	signIn := "session"
	if p := middleware.GetMCPPrincipal(ctx); p != nil {
		signIn = "application"
	} else if middleware.IsDelegatedCredential(ctx) {
		signIn = middleware.AuthProviderAPIKey
	}
	meta := map[string]any{
		"sign_in":        signIn,
		"server_version": version.Get().Version,
		"skills_version": skillpack.Default.Version,
	}
	h.noteScope(ctx, tenantID, meta)
	return untrustedResult(names, meta), nil
}

// buildGuidePrompts are the skills as prompts, for applications that show
// prompts to the person. A new skill is added here and to the module registry
// by name, so nothing becomes open to every connection unseen.
func buildGuidePrompts() []mcpPrompt {
	prompts := []mcpPrompt{
		{Name: "openctem-check-cve"},
		{Name: "openctem-my-work-today"},
	}
	for i := range prompts {
		p := &prompts[i]
		s, ok := skillpack.Default.Find(p.Name)
		if !ok {
			panic("mcp: no skill " + p.Name)
		}
		p.Description, p.Arguments = s.Summary, []mcpPromptArg{}
		p.build = func(context.Context, string, map[string]string) (mcpPromptResult, error) {
			return mcpPromptResult{Description: s.Summary, Messages: []mcpPromptMessage{userMessage(s.Guide.String())}}, nil
		}
	}
	return prompts
}
