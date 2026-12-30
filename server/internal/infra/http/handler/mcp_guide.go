package handler

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/openctemio/openctem/server/internal/app/skillpack"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	mcpoauthdom "github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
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
	Name    string `json:"name"`
	Version string `json:"version"`
	// File is set when Guide is one of the files of the skill.
	File  string         `json:"file,omitempty"`
	Guide skillpack.Text `json:"guide"`
}

// trustedGuide reports whether result is a guide of the embedded package.
func trustedGuide(result any) bool {
	g, ok := result.(mcpGuideResult)
	if !ok {
		return false
	}
	ours, ok := guideResult(g.Name, g.File)
	return ok && g == ours
}

// guideResult is the guide of that name, or one of its files.
func guideResult(name, file string) (mcpGuideResult, bool) {
	s, ok := skillpack.Default.Find(name)
	text := s.Guide
	if ok && file != "" {
		text, ok = skillpack.Default.File(name, file)
	}
	return mcpGuideResult{Name: s.Name, Version: s.Version, File: file, Guide: text}, ok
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

// guideSchema is the input schema of get_guide: names out of ours.
func guideSchema() json.RawMessage {
	type field struct {
		Type        string   `json:"type"`
		Enum        []string `json:"enum"`
		Description string   `json:"description"`
	}
	type fields struct {
		Name field `json:"name"`
		File field `json:"file"`
	}
	name := field{Type: "string", Description: "the guide to read; leave it out for the list"}
	file := field{Type: "string", Description: "a file that this guide sends you to; only with name"}
	for _, s := range skillpack.Default.Skills {
		name.Enum = append(name.Enum, s.Name)
		file.Enum = append(file.Enum, s.Files...)
	}
	slices.Sort(file.Enum)
	file.Enum = slices.Compact(file.Enum)
	schema, err := json.Marshal(struct {
		Type       string `json:"type"`
		Properties fields `json:"properties"`
	}{Type: "object", Properties: fields{Name: name, File: file}})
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
			Description: "How to do a common job with these tools from start to end: what needs me today, check findings until none " +
				"is left, fix them, do we have this CVE, look into an asset, write up a pentest finding, weekly report, connection " +
				"problems. Read the guide before the job unless the skill of the same name is installed. Without name it lists the " +
				"guides. The text belongs to " + brand.Name() + " and is the same for every organization.",
			InputSchema: guideSchema(),
			call:        h.toolGetGuide,
		},
		{
			Name: "about_connection",
			Description: "Which organization and person this connection works for, how it signed in, whose data it reads " +
				"(data_scope, visible_assets), whether it may change data, and the version of the server. Ask it when several " + brand.Name() + " connections exist, or before saying whose data an answer is " +
				"about." + mcpUntrustedHint,
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
			call:        h.toolAboutConnection,
		},
	}
}

func (h *MCPHandler) toolGetGuide(_ context.Context, _ string, raw json.RawMessage) (any, error) {
	var a struct {
		Name string `json:"name"`
		File string `json:"file"`
	}
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Name == "" && a.File == "" {
		return map[string]any{"guides": skillpack.Default.Skills}, nil
	}
	g, ok := guideResult(a.Name, a.File)
	if !ok {
		return nil, toolInputError{"no guide or file of that name; call get_guide without arguments for the list"}
	}
	return g, nil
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
	if flow := signInFlow(ctx); flow != "" {
		meta["sign_in_flow"] = flow
	}
	// Whether this application gets the details of findings, and if not why.
	if p := middleware.GetMCPPrincipal(ctx); p != nil && p.Details != "" {
		meta["finding_details"] = string(p.Details)
	}
	h.noteReach(ctx, tenantID, meta)
	// Whether any tool that changes data, or asks its person to, is open to
	// this connection, so that nobody guesses it from the list of tools.
	meta["may_change_data"] = slices.ContainsFunc(h.tools, func(t mcpTool) bool {
		return t.changes() && h.offered(ctx, tenantID, &t)
	})
	return untrustedResult(names, meta), nil
}

// The values of data_scope and sign_in_flow in about_connection. Programs
// read them, so they do not change.
const (
	mcpDataScopeAll    = "all_organization"
	mcpDataScopeGroups = "own_groups"
	mcpSignInBrowser   = "browser"
	mcpSignInDevice    = "device"
)

// signInFlow is how the person of an application signed in: in the browser,
// or with a code typed in on another device. Empty for a key and a session.
func signInFlow(ctx context.Context) string {
	p := middleware.GetMCPPrincipal(ctx)
	if p == nil {
		return ""
	}
	switch p.Flow {
	case mcpoauthdom.FlowCode:
		return mcpSignInBrowser
	case mcpoauthdom.FlowDevice:
		return mcpSignInDevice
	}
	return ""
}

// noteReach adds what the connection sees as fields a program can read, next
// to scope_notice for the reader of a text: data_scope, and visible_assets
// when the connection may read assets. Both are best effort: a failed lookup
// leaves its field out, and a missing field means unknown.
func (h *MCPHandler) noteReach(ctx context.Context, tenantID string, meta map[string]any) {
	if s := h.dataScope(ctx, tenantID); s != "" {
		meta["data_scope"] = s
	}
	visible, counted := h.noteScope(ctx, tenantID, meta)
	if h.assets == nil || !middleware.HasPermission(ctx, string(permission.AssetsRead)) {
		return
	}
	if !middleware.ReadsOnOwnScope(ctx) {
		// noteScope counts only for a connection on its person's own scope.
		visible, counted = h.visibleAssets(ctx, tenantID)
	}
	if counted {
		meta["visible_assets"] = visible
	}
}

// dataScope says whose data the caller reads, by the rule the reads follow
// (datascope.Enforcer): a key and an application read what their person's
// groups own, except an application its person allowed to read all
// organization data; a session reads all of it for an administrator or a
// full-data role. Empty when the role could not be read. It does not say
// that some assets may stay hidden even then.
func (h *MCPHandler) dataScope(ctx context.Context, tenantID string) string {
	if middleware.ReadsOnOwnScope(ctx) {
		return mcpDataScopeGroups
	}
	if middleware.IsDelegatedCredential(ctx) || callerIsAdmin(ctx) {
		return mcpDataScopeAll
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil || h.roles == nil {
		return ""
	}
	full, err := h.roles.HoldsFullDataRole(ctx, tid, actingUser(ctx))
	switch {
	case err != nil:
		return ""
	case full:
		return mcpDataScopeAll
	}
	return mcpDataScopeGroups
}

// buildGuidePrompts are the skills as prompts, for applications that show
// prompts to the person. A new skill is added here and to the module registry
// by name, so nothing becomes open to every connection unseen.
func buildGuidePrompts() []mcpPrompt {
	prompts := []mcpPrompt{
		{Name: "openctem-check-assets"},
		{Name: "openctem-check-cve"},
		{Name: "openctem-fix-findings"},
		{Name: "openctem-my-work-today"},
		{Name: "openctem-setup"},
		{Name: "openctem-verify-findings"},
		{Name: "openctem-weekly-report"},
		{Name: "openctem-write-findings"},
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
