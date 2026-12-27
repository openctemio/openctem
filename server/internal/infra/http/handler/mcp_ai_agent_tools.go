package handler

// Tools of an AI agent a person connected (docs/specs/agent-work.md). They
// belong to the connection itself: an oct_ key and the assistant have none.

import (
	"context"
	"encoding/json"
	"errors"

	aiagentworkapp "github.com/openctemio/openctem/server/internal/app/aiagentwork"
	mcpoauthapp "github.com/openctemio/openctem/server/internal/app/mcpoauth"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/brand"
	"github.com/openctemio/openctem/server/pkg/domain/aiagentwork"
	moduledom "github.com/openctemio/openctem/server/pkg/domain/module"
)

const (
	mcpErrConnectionRequired = "connection_required"
	mcpErrTooOften           = "too_often"
)

// mcpAIAgentWork is the work service as the tools need it (*aiagentwork.Service).
type mcpAIAgentWork interface {
	Describe(ctx context.Context, p *mcpoauthapp.Principal, version string, skills []aiagentwork.DeclaredSkill, actor mcpoauthapp.Actor) ([]aiagentworkapp.Described, error)
}

// SetAIAgentWork adds the tools with which a connected agent says what it can do.
func (h *MCPHandler) SetAIAgentWork(s mcpAIAgentWork) {
	h.aiAgentWork = s
	h.tools = append(h.tools, h.buildAIAgentTools()...)
}

func (h *MCPHandler) buildAIAgentTools() []mcpTool {
	return []mcpTool{{
		Name: "describe_agent",
		Description: "Tell " + brand.Name() + " which kinds of work you can do: check (is a finding real) and fix_steps (how to fix " +
			"it). Call it once after connecting and again only when that changes. It gives you no work and no access: state " +
			"needs_consent means that the person has to agree to that kind first, on their page of connected applications. Set " +
			"touches_target to false only for work that never sends a request to the target; left out, it counts as true.",
		InputSchema: json.RawMessage(`{"type":"object","properties":{` +
			`"version":{"type":"string","description":"your version, at most 64 characters"},` +
			`"skills":{"type":"array","maxItems":20,"description":"every kind of work you can do; what is missing you cannot do","items":{"type":"object","properties":{` +
			`"kind":{"type":"string","description":"check or fix_steps"},` +
			`"touches_target":{"type":"boolean","description":"this work may send requests to the target"},` +
			`"cwe_ids":{"type":"array","maxItems":100,"items":{"type":"string"},"description":"weakness classes you are good at, such as CWE-79"}},` +
			`"required":["kind"]}}},"required":["skills"]}`),
		Module:        moduledom.ModuleAITriage, // as POST /agent-work
		OwnConnection: true,
		call:          h.toolDescribeAIAgent,
	}}
}

func (h *MCPHandler) toolDescribeAIAgent(ctx context.Context, _ string, raw json.RawMessage) (any, error) {
	p := middleware.GetMCPPrincipal(ctx)
	if h.aiAgentWork == nil || p == nil {
		return nil, errors.New("describe_agent: no connection")
	}
	var a struct {
		Version string                      `json:"version"`
		Skills  []aiagentwork.DeclaredSkill `json:"skills"`
	}
	if err := parseToolArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Skills == nil {
		return nil, toolInputError{"skills is required; an empty list says that you do no work"}
	}
	out, err := h.aiAgentWork.Describe(ctx, p, a.Version, a.Skills, mcpoauthapp.Actor{RequestID: middleware.GetRequestID(ctx)})
	if err != nil {
		return nil, err
	}
	return map[string]any{"skills": out}, nil
}
