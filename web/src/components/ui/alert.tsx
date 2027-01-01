import * as React from 'react'
import { cva, type VariantProps } from 'class-variance-authority'

import { cn } from '@/lib/utils'

// A notice is as wide as the column it sits in, at every width: its edges
// line up with the blocks above and below it (web/docs/ui-style-contract.md,
// "Page widths"). A page that should be narrower declares a page width. Its
// sentences use the box's width up to --line-max (60rem), the
// widest line a wide screen allows, so they never run 1500 px in a list
// page's notice.
const alertVariants = cva(
  'relative w-full rounded-lg border px-4 py-3 text-body grid has-[>svg]:grid-cols-[calc(var(--spacing)*4)_1fr] grid-cols-[0_1fr] has-[>svg]:gap-x-3 gap-y-0.5 items-start [&>svg]:size-4 [&>svg]:translate-y-0.5 [&>svg]:text-current',
  {
    variants: {
      variant: {
        default: 'bg-card text-foreground',
        destructive:
          'text-destructive bg-card [&>svg]:text-current *:data-[slot=alert-description]:text-destructive/90',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  }
)

/**
 * A notice in the page. Only the destructive variant (an error) is announced
 * as an alert, interrupting a screen reader; any other notice is a polite
 * `status`, read in turn. `__tests__/alert-roles.test.ts` keeps it that way.
 */
function Alert({
  className,
  variant,
  ...props
}: React.ComponentProps<'div'> & VariantProps<typeof alertVariants>) {
  return (
    <div
      data-slot="alert"
      role={variant === 'destructive' ? 'alert' : 'status'}
      className={cn(alertVariants({ variant }), className)}
      {...props}
    />
  )
}

function AlertTitle({ className, ...props }: React.ComponentProps<'div'>) {
  return (
    <div
      data-slot="alert-title"
      className={cn(
        'col-start-2 min-h-4 max-w-(--line-max) min-w-0 break-words font-medium tracking-tight',
        className
      )}
      {...props}
    />
  )
}

function AlertDescription({ className, ...props }: React.ComponentProps<'div'>) {
  return (
    <div
      data-slot="alert-description"
      className={cn(
        // Block flow, not grid: as a grid every text run and inline element
        // (<strong>, <code>, links) became its own row, splitting sentences.
        // A long address or name breaks instead of widening the notice.
        'col-start-2 max-w-(--line-max) min-w-0 space-y-1 break-words text-body [&_p]:leading-relaxed',
        className
      )}
      {...props}
    />
  )
}

export { Alert, AlertTitle, AlertDescription }
