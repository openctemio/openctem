/**
 * A block of machine text (commands, config, JSON, a secret value) in the
 * mono font, one way everywhere. Lines never break inside a word: `break-all`
 * cut "tha/t" and "OPENCTE/M_CA" in the sensor install commands.
 *
 * - Commands and config (`wrap` off, the default) keep their lines exactly as
 *   they are copied; a long line scrolls inside the block, never the page.
 * - Data read as text (`wrap`) wraps at spaces; a single token longer than
 *   the block (a key, a hash, a URL) breaks only where it has to.
 *
 * The page gives the frame (border, background, padding, max height).
 */
import * as React from 'react'

import { cn } from '@/lib/utils'

export interface CodeBlockProps extends React.ComponentProps<'pre'> {
  /** Wrap long lines at spaces instead of scrolling them sideways. */
  wrap?: boolean
}

export function CodeBlock({ wrap = false, className, ...props }: CodeBlockProps) {
  return (
    <pre
      data-slot="code-block"
      data-wrap={wrap ? '' : undefined}
      className={cn(
        'min-w-0 overflow-auto font-mono text-xs',
        wrap ? 'whitespace-pre-wrap [overflow-wrap:anywhere]' : 'whitespace-pre',
        className
      )}
      {...props}
    />
  )
}
