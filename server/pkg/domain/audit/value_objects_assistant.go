package audit

// The in-product assistant (docs/architecture/ai-assistant.md): the
// organization's settings and a person deleting their conversations.

const (
	// ActionAssistantSettingsUpdated records a change of the organization's
	// assistant settings (critical when it loosened them).
	ActionAssistantSettingsUpdated Action = "assistant.settings_updated"
	// ActionAssistantConversationsDeleted records a person deleting one or
	// all of their own conversations.
	ActionAssistantConversationsDeleted Action = "assistant.conversations_deleted"
	// ActionAssistantQuestionAsked records that a person asked the assistant
	// a question: how it ended, the model, the tokens and the tools it read.
	// Never the question or the answer.
	ActionAssistantQuestionAsked Action = "assistant.question_asked"
)

var _ = registerActions("assistant", map[Action]Severity{
	ActionAssistantSettingsUpdated:      SeverityMedium,
	ActionAssistantConversationsDeleted: SeverityLow,
	ActionAssistantQuestionAsked:        SeverityLow,
})
