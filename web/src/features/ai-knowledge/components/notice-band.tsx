import type { ReactNode } from 'react'

import { STATUS_TONE_BG, STATUS_TONE_TEXT } from '@/lib/status-colors'
import { cn } from '@/lib/utils'

/** A line above the text: what happened, and what can be done about it. */
export function NoticeBand({
  tone = 'warning',
  title,
  children,
  actions,
}: {
  tone?: 'warning' | 'danger' | 'plain'
  title: ReactNode
  children?: ReactNode
  actions?: ReactNode
}) {
  return (
    <div
      role={tone === 'plain' ? 'note' : 'alert'}
      className={cn(
        'flex flex-wrap items-center gap-x-4 gap-y-2 border-b px-4 py-2 text-dense',
        tone === 'warning' && [STATUS_TONE_BG.accepted, STATUS_TONE_TEXT.accepted],
        tone === 'danger' && 'bg-tone-danger-bg text-tone-danger-fg',
        tone === 'plain' && 'bg-muted'
      )}
    >
      <div className="min-w-0 flex-1 basis-64">
        <p className="font-semibold">{title}</p>
        {children && <div className="break-words">{children}</div>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}
