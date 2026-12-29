import type { ReactNode } from 'react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { cn } from '@/lib/utils'

const TONE = {
  info: 'border-info/30 bg-info/10',
  warning: 'border-warning/40 bg-warning/10',
} as const

/**
 * A notice with the one thing to do about it: the button stands at the end of the
 * line, and under the text, as wide as the notice, on a phone.
 */
export function NoticeRow({
  tone = 'info',
  title,
  action,
  children,
}: {
  tone?: keyof typeof TONE
  title?: ReactNode
  action?: ReactNode
  children: ReactNode
}) {
  return (
    <Alert className={cn('flex flex-col gap-3 sm:flex-row sm:items-center', TONE[tone])}>
      <div className="min-w-0 flex-1 space-y-1">
        {title && <AlertTitle>{title}</AlertTitle>}
        <AlertDescription className="text-foreground">{children}</AlertDescription>
      </div>
      {action && <div className="shrink-0 max-sm:[&>*]:w-full">{action}</div>}
    </Alert>
  )
}
