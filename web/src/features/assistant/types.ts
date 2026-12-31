/** The in-product assistant (API docs: architecture/ai-assistant.md). */

export type AssistantOffReason = 'assistant_off' | 'ai_off' | 'no_model' | 'budget' | 'no_ai_access'

export interface AssistantStatus {
  enabled: boolean
  reason?: AssistantOffReason
  /** The person may change the organization's AI settings. */
  can_configure: boolean
  /** With reason budget: the limit reached is the organization's own, for its own AI key. */
  own_limit?: boolean
  /** When the used up budget starts again (reason budget). */
  resets_at?: string
}

/** A record an answer uses, by the name it has now. */
export interface AssistantCitation {
  type: string
  id: string
  label: string
  /** Built by the API: a console path, or a documentation page (type help). */
  href: string
  /** A finding's own severity, asset and deadline, as the record has them now. */
  severity?: string
  asset?: string
  due?: string
  /** The answer lists the record, with the model's one line on it. */
  row?: boolean
  why?: string
}

/** One tool the answer read, or was refused. */
export interface AssistantStep {
  tool: string
  /** Rows read; only while the answer is being written. */
  rows?: number
  error?: string
  /** The permission the person lacks (error permission_denied). */
  needs?: string
  /** Only part of what matches was used: read of total, or a result cut. */
  part?: boolean
  read?: number
  total?: number
  capped?: boolean
  cut?: boolean
  /** Nothing matched. */
  empty?: boolean
  /** The console list that shows exactly what was counted. */
  list?: string
}

export type AssistantMessageStatus = 'complete' | 'partial' | 'canceled' | 'failed'

export interface AssistantMessage {
  id: string
  role: 'user' | 'assistant'
  /** In an answer, `[[type:id]]` marks where a citation belongs. */
  content: string
  citations: AssistantCitation[]
  steps: AssistantStep[]
  status: AssistantMessageStatus
  unchecked_numbers: boolean
  /** More rows matched than were read: the answer covers part of the data. */
  part_of_data: boolean
  /** The lists' default left findings out of what was read. */
  left_out: boolean
  /** Reopened: its numbers are from then, with the access the person had then. */
  earlier_numbers?: boolean
  /** The answer used something the person can no longer open. */
  hidden: boolean
  ai: boolean
  model?: string
  created_at: string
}

export interface AssistantConversation {
  id: string
  title: string
  created_at: string
  updated_at: string
  expires_at?: string
}

export interface AssistantConversationDetail extends AssistantConversation {
  messages: AssistantMessage[]
}

export interface AssistantConversationPage {
  items: AssistantConversation[]
  next_cursor?: string
}

/** What the person has open: a record's type and id, never its content. */
export interface AssistantPage {
  type: 'finding' | 'asset' | 'campaign' | 'vulnerability' | 'scan' | 'sensor'
  id: string
}
