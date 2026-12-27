package audit

// Work a person gives to an AI agent they connected (docs/specs/agent-work.md).
// The note never goes into an entry.

const (
	// ActionAIWorkGiven records one giving, of one finding or of many.
	ActionAIWorkGiven Action = "ai_work.given"
	// ActionAIWorkStopped records a person ending a piece of work.
	ActionAIWorkStopped Action = "ai_work.stopped"
	// ActionMCPAIAgentKindsAgreed records a person choosing which kinds of work an
	// application they connected may be given.
	ActionMCPAIAgentKindsAgreed Action = "mcp_agent.kinds_agreed"
	// ActionMCPAIAgentDescribed records an application changing what it says it can
	// do. It gives the application nothing.
	ActionMCPAIAgentDescribed Action = "mcp_agent.described"
)

const (
	// ResourceTypeAIWork is a giving or a piece of work.
	ResourceTypeAIWork ResourceType = "ai_work"
	// ResourceTypeMCPAIAgent is an application a person connected.
	ResourceTypeMCPAIAgent ResourceType = "mcp_agent"
)

var _ = registerActions("ai_work", map[Action]Severity{
	ActionAIWorkGiven:           SeverityLow,
	ActionAIWorkStopped:         SeverityLow,
	ActionMCPAIAgentKindsAgreed: SeverityMedium,
	ActionMCPAIAgentDescribed:   SeverityLow,
})
