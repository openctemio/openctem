'use client'

import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import type { MessageTemplateIssue } from '@/features/integrations/types/integration.types'
import { templateIssueNote } from '../lib/message-template'

/**
 * The line that says a channel's stored message layout is not used (or uses
 * old variables), under its status in the list and above the layout in the
 * edit dialog. Renders nothing when the layout is fine.
 *
 * `compact` (a table cell): the short form, whole on one line, with the full
 * sentence in a tooltip; the edit dialog and the phone card show the full
 * sentence, so the tooltip is never the only place it lives. A long sentence
 * in a status cell was cut mid-word ("... Update it before you save: u").
 */
export function TemplateIssueNote({
  issue,
  compact = false,
  className,
}: {
  issue: MessageTemplateIssue | undefined
  compact?: boolean
  className?: string
}) {
  const { t } = useTranslation()
  const note = templateIssueNote(issue, t)
  if (!note) return null
  const tone = note.tone === 'error' ? 'text-destructive' : 'text-muted-foreground'
  if (compact) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span
            data-testid="template-issue-note"
            role={note.tone === 'error' ? 'status' : undefined}
            aria-description={note.text}
            tabIndex={0}
            className={cn('block w-fit cursor-help text-xs', tone, className)}
          >
            {note.short}
          </span>
        </TooltipTrigger>
        <TooltipContent side="bottom">{note.text}</TooltipContent>
      </Tooltip>
    )
  }
  return (
    <span
      data-testid="template-issue-note"
      role={note.tone === 'error' ? 'status' : undefined}
      className={cn('block text-xs [overflow-wrap:anywhere]', tone, className)}
    >
      {note.text}
    </span>
  )
}
