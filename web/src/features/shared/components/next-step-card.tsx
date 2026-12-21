'use client'

import type { ReactNode } from 'react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { safeHref } from '@/lib/safe-href'
import { cn } from '@/lib/utils'

/**
 * One next step on an overview: a small label, what to do, one line on why
 * (or what it changes), and one button. A page shows at most one: the step
 * is picked by fixed, ranked rules, so the same data always gives the same
 * step. Without an action (everything is done) the card is plain text.
 */
export function NextStepCard({
  label,
  title,
  why,
  action,
  className,
}: {
  /** "Next step" (translated). */
  label: string
  title: string
  why?: ReactNode
  action?: { label: string; href: string }
  className?: string
}) {
  const href = action ? safeHref(action.href) : null
  return (
    <section
      data-slot="next-step-card"
      aria-label={label}
      className={cn(
        'flex min-w-0 flex-wrap items-center justify-between gap-3 rounded-lg border bg-card p-4 sm:p-5',
        className
      )}
    >
      <div className="min-w-0 space-y-1">
        <p className="text-xs font-medium text-muted-foreground">{label}</p>
        <p className="font-medium text-pretty">{title}</p>
        {why ? <p className="text-sm text-muted-foreground text-pretty">{why}</p> : null}
      </div>
      {action && href ? (
        <Button asChild size="sm" className="shrink-0">
          <Link href={href}>{action.label}</Link>
        </Button>
      ) : null}
    </section>
  )
}
