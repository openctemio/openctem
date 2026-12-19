'use client'

import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import type { MessageTemplateIssue } from '@/features/integrations/types/integration.types'
import { templateIssueNote } from '../lib/message-template'

/**
 * The line that says a channel's stored message layout is not used (or uses
 * old variables), under its status in the list and above the layout in the
 * edit dialog. Renders nothing when the layout is fine.
 */
export function TemplateIssueNote({
  issue,
  className,
}: {
  issue: MessageTemplateIssue | undefined
  className?: string
}) {
  const { t } = useTranslation()
  const note = templateIssueNote(issue, t)
  if (!note) return null
  return (
    <span
      data-testid="template-issue-note"
      role={note.tone === 'error' ? 'status' : undefined}
      className={cn(
        'block text-xs [overflow-wrap:anywhere]',
        note.tone === 'error' ? 'text-destructive' : 'text-muted-foreground',
        className
      )}
    >
      {note.text}
    </span>
  )
}
