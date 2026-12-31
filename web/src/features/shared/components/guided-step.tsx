'use client'

/**
 * One numbered step of a guided setup on a page (pair a sensor, set up an
 * organization's single sign-on): its number in a circle, a heading, an
 * optional state, then the step's content. Unlike the wizard's step strip, every
 * step is open at once, so a person sees the whole path and where they are.
 * A long path passes `open` and `onToggle` and folds: the headings stay, one
 * step shows its content (useOpenStep keeps which).
 *
 * The state is the record's real state, never a guess: `done` draws a tick
 * in place of the number, `waiting` a clock (something outside this page has
 * to happen, such as an owner's approval). The circle keeps one size in
 * every state, so nothing moves when a step completes. The state's words go
 * in `stateLabel`, shown and read right after the heading; `warning` puts a
 * warning sign before them.
 */

import { useState, type ReactNode } from 'react'
import { AlertTriangle, Check, ChevronDown, Clock } from 'lucide-react'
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
  /** The state needs the person's care ("0 assets"). */
  warning?: boolean
  /** A folding step: whether its content shows. Left out, the step is always open. */
  open?: boolean
  onToggle?: () => void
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
  warning = false,
  open,
  onToggle,
  as: Tag = 'section',
  className,
  children,
}: GuidedStepProps) {
  const folds = open !== undefined
  const label = stateLabel && (
    <span
      className={cn(
        'text-xs font-normal text-muted-foreground',
        warning && 'inline-flex items-center gap-1'
      )}
      data-slot="guided-step-state"
    >
      {warning && <AlertTriangle className="size-3.5 shrink-0 text-warning" aria-hidden />}
      {stateLabel}
    </span>
  )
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
          // The middle of the taller heading button on a phone.
          folds && 'max-md:mt-1',
          state === 'done'
            ? 'border-foreground bg-foreground text-background'
            : open
              ? 'border-foreground'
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
        {folds ? (
          <h3 className="text-sm font-semibold">
            <button
              type="button"
              aria-expanded={open}
              onClick={onToggle}
              className="flex min-h-7 w-full cursor-pointer items-center justify-between gap-2 text-start max-md:min-h-9"
            >
              <span className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span id={id} className={cn(!open && state !== 'done' && 'text-muted-foreground')}>
                  {title}
                </span>
                {label}
              </span>
              <ChevronDown
                className={cn(
                  'size-4 shrink-0 text-muted-foreground transition-transform',
                  open && 'rotate-180'
                )}
                aria-hidden
              />
            </button>
          </h3>
        ) : (
          <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 pt-1">
            <h3 id={id} className="text-sm font-semibold">
              {title}
            </h3>
            {label}
          </div>
        )}
        {folds ? open && <div className="space-y-3 pb-2">{children}</div> : children}
      </div>
    </Tag>
  )
}

/** An ordered list of GuidedStep items (`as="li"`). */
export function GuidedSteps({ children, className }: { children: ReactNode; className?: string }) {
  return <ol className={cn('space-y-6', className)}>{children}</ol>
}

/**
 * Which step of a folding list is open. Until the person opens or closes one
 * it is the first step that is not known to be done, and it moves on when that
 * step gets done. `start` opens another step first, for a link that leads to it.
 */
export function useOpenStep(done: boolean[], start?: number) {
  const first = done.indexOf(false) + 1
  const [picked, setPicked] = useState<{ step: number; first: number } | null>(
    start ? { step: start, first } : null
  )
  // A step that got done since the person chose hands the lead back. After the
  // last one there is no lead: what they opened, with its result, stays open.
  const current = picked && (picked.first === first || first === 0) ? picked.step : first
  return {
    current,
    stepProps: (n: number) => ({
      open: current === n,
      onToggle: () => setPicked({ step: current === n ? 0 : n, first }),
    }),
    go: (n: number) => setPicked({ step: n, first }),
  }
}
