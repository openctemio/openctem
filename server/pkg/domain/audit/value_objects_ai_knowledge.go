package audit

// Knowledge sources for AI agents (docs/architecture/ai-knowledge.md): who
// added, approved, rejected, disabled or deleted the text AI agents retrieve.

const (
	ActionAIKnowledgeSourceCreated  Action = "ai_knowledge.source_created"
	ActionAIKnowledgeSourceUpdated  Action = "ai_knowledge.source_updated"
	ActionAIKnowledgeSourceApproved Action = "ai_knowledge.source_approved"
	ActionAIKnowledgeSourceRejected Action = "ai_knowledge.source_rejected"
	ActionAIKnowledgeSourceDisabled Action = "ai_knowledge.source_disabled"
	ActionAIKnowledgeSourceDeleted  Action = "ai_knowledge.source_deleted"
	ActionAIKnowledgeDocumentAdded  Action = "ai_knowledge.document_added"
	// ActionAIKnowledgeDocumentDeleted removes every version of a document.
	ActionAIKnowledgeDocumentDeleted Action = "ai_knowledge.document_deleted"

	// The workspace (docs/specs/ai-knowledge-workspace.md). Saving a draft is
	// recorded once per person, when they start on it.
	ActionAIKnowledgeDraftStarted     Action = "ai_knowledge.draft_started"
	ActionAIKnowledgeDraftDiscarded   Action = "ai_knowledge.draft_discarded"
	ActionAIKnowledgeDocumentSent     Action = "ai_knowledge.document_sent"
	ActionAIKnowledgeDocumentRenamed  Action = "ai_knowledge.document_renamed"
	ActionAIKnowledgeDocumentRestored Action = "ai_knowledge.document_restored"
	ActionAIKnowledgeDocumentMoved    Action = "ai_knowledge.document_moved"
	ActionAIKnowledgeDocumentApproved Action = "ai_knowledge.document_approved"
	ActionAIKnowledgeDocumentRejected Action = "ai_knowledge.document_rejected"
)

// ResourceTypeAIKnowledge is the resource of knowledge source audit rows.
const ResourceTypeAIKnowledge ResourceType = "ai_knowledge"

var _ = registerActions("ai_knowledge", map[Action]Severity{
	ActionAIKnowledgeSourceCreated:   SeverityMedium,
	ActionAIKnowledgeSourceUpdated:   SeverityLow,
	ActionAIKnowledgeSourceApproved:  SeverityHigh,
	ActionAIKnowledgeSourceRejected:  SeverityMedium,
	ActionAIKnowledgeSourceDisabled:  SeverityMedium,
	ActionAIKnowledgeSourceDeleted:   SeverityMedium,
	ActionAIKnowledgeDocumentAdded:   SeverityMedium,
	ActionAIKnowledgeDocumentDeleted: SeverityMedium,

	ActionAIKnowledgeDraftStarted:     SeverityLow,
	ActionAIKnowledgeDraftDiscarded:   SeverityLow,
	ActionAIKnowledgeDocumentSent:     SeverityMedium,
	ActionAIKnowledgeDocumentRenamed:  SeverityLow,
	ActionAIKnowledgeDocumentRestored: SeverityLow,
	ActionAIKnowledgeDocumentMoved:    SeverityHigh,
	ActionAIKnowledgeDocumentApproved: SeverityHigh,
	ActionAIKnowledgeDocumentRejected: SeverityMedium,
})
