'use client'

import * as React from 'react'
import { Info } from 'lucide-react'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { cn } from '@/lib/utils'

/**
 * Text that explains itself on demand: the text, then a small info icon, and
 * the explanation in a tooltip. The icon is the affordance; the text is never
 * underlined (a dotted underline reads as a broken link, and a phone has no
 * hover to discover it). One component for every such hint.
 *
 * - Pointer: the tooltip opens on hover, like any other.
 * - Keyboard: the whole hint is one button; focus opens the tooltip.
 * - Touch: a tap opens it and a second tap (or a tap elsewhere) closes it.
 *
 * `srHint` is read with the text when the explanation is plain text, so a
 * screen reader hears it without opening anything.
 */
export function HintText({
  children,
  hint,
  srHint,
  className,
  contentClassName,
  side,
  ...props
}: Omit<React.ComponentProps<'button'>, 'children' | 'type'> & {
  /** The visible text. */
  children: React.ReactNode
  /** What the tooltip says. */
  hint: React.ReactNode
  /** The explanation as text for assistive technology (visually hidden). */
  srHint?: string
  contentClassName?: string
  side?: React.ComponentProps<typeof TooltipContent>['side']
}) {
  const [open, setOpen] = React.useState(false)
  return (
    <Tooltip open={open} onOpenChange={setOpen}>
      <TooltipTrigger asChild>
        <button
          type="button"
          data-slot="hint-text"
          {...props}
          // Inline text, not a control: row checks treat it as a text link
          // (it never takes a control height beside the row's buttons).
          data-variant="link"
          // A tap toggles the tooltip; the trigger would otherwise close it on
          // pointer down and never open it on a touch screen.
          onPointerDown={(e) => {
            props.onPointerDown?.(e)
            if (e.pointerType !== 'mouse') e.preventDefault()
          }}
          onClick={(e) => {
            props.onClick?.(e)
            e.preventDefault()
            e.stopPropagation()
            setOpen((o) => !o)
          }}
          className={cn(
            'inline-flex max-w-full min-w-0 cursor-help items-center gap-1 rounded-sm text-start outline-none focus-visible:ring-2 focus-visible:ring-ring',
            className
          )}
        >
          <span className="min-w-0">{children}</span>
          <Info data-slot="hint-text-icon" className="size-3.5 shrink-0 opacity-70" aria-hidden />
          {srHint ? <span className="sr-only"> {srHint}</span> : null}
        </button>
      </TooltipTrigger>
      <TooltipContent side={side} className={cn('max-w-xs text-cap', contentClassName)}>
        {hint}
      </TooltipContent>
    </Tooltip>
  )
}
