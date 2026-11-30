'use client'

/**
 * One numbered step of a guided setup on a page (pair a sensor, set up an
 * organization's single sign-on): its number in a circle, a heading, an
 * optional state, then the step's content. Unlike the wizard's step strip, every
 * step is open at once, so a person sees the whole path and where they are.
 *
 * The state is the record's real state, never a guess: `done` draws a tick
 * in place of the number, `waiting` a clock (something outside this page has
 * to happen, such as an owner's approval). The circle keeps one size in
 * every state, so nothing moves when a step completes. The state's words go
 * in `stateLabel`, shown and read right after the heading.
 */

import type { ReactNode } from 'react'
import { Check, Clock } from 'lucide-react'
import { cn } from '@/lib/utils'

export type GuidedStepState = 'todo' | 'done' | 'waiting'

export interface GuidedStepProps {
  n: number
  /** The heading's id (the step is labelled by it). */
  id: string
  title: string
  state?: GuidedStepState
  /** The state in words ("Done", "Waiting for an owner's approval", "Optional"). */
  stateLabel?: string
  /** `li` inside a GuidedSteps list; `section` on its own. */
  as?: 'section' | 'li'
  className?: string
  children?: ReactNode
}

export function GuidedStep({
  n,
  id,
  title,
  state = 'todo',
  stateLabel,
  as: Tag = 'section',
  className,
  children,
}: GuidedStepProps) {
  return (
    <Tag
      aria-labelledby={id}
      data-state={state}
      className={cn('grid grid-cols-[1.75rem_minmax(0,1fr)] gap-3', className)}
    >
      <span
        aria-hidden
        className={cn(
          'grid size-7 place-items-center rounded-full border text-xs font-semibold',
          state === 'done'
            ? 'border-foreground bg-foreground text-background'
            : 'text-muted-foreground'
        )}
      >
        {state === 'done' ? (
          <Check className="size-4" />
        ) : state === 'waiting' ? (
          <Clock className="size-4" />
        ) : (
          n
        )}
      </span>
      <div className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 pt-1">
          <h3 id={id} className="text-sm font-semibold">
            {title}
          </h3>
          {stateLabel && (
            <span className="text-xs text-muted-foreground" data-slot="guided-step-state">
              {stateLabel}
            </span>
          )}
        </div>
        {children}
      </div>
    </Tag>
  )
}

/** An ordered list of GuidedStep items (`as="li"`). */
export function GuidedSteps({ children, className }: { children: ReactNode; className?: string }) {
  return <ol className={cn('space-y-6', className)}>{children}</ol>
}
