package middleware

import "context"

type aiAgentLimitKey struct{}

// WithAIAgentLimit marks ctx as an AI agent's work for the person of ctx.
// blocked names the permissions the organization keeps from agents
// (docs/specs/ai-acts.md). HasPermission then refuses them whatever the
// person holds, so every check of a tool, of a part of its answer and of the
// list of tools follows the same choice. A limit already in ctx stays.
func WithAIAgentLimit(ctx context.Context, blocked func(permission string) bool) context.Context {
	if outer, ok := ctx.Value(aiAgentLimitKey{}).(func(string) bool); ok {
		inner := blocked
		blocked = func(p string) bool { return outer(p) || inner(p) }
	}
	return context.WithValue(ctx, aiAgentLimitKey{}, blocked)
}

// KeptFromAIAgents reports whether the organization keeps permission from
// the agent that ctx belongs to, whatever its person holds.
func KeptFromAIAgents(ctx context.Context, permission string) bool {
	return aiAgentBlocked(ctx, permission)
}

func aiAgentBlocked(ctx context.Context, permission string) bool {
	blocked, ok := ctx.Value(aiAgentLimitKey{}).(func(string) bool)
	return ok && blocked(permission)
}
