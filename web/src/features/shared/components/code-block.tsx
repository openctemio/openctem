/**
 * A block of machine text (commands, config, JSON, a secret value) in the
 * mono font, one way everywhere. Lines never break inside a word: `break-all`
 * cut "tha/t" and "OPENCTE/M_CA" in the sensor install commands.
 *
 * - Files and config (neither prop, the default) keep their lines exactly as
 *   they are copied; a long line scrolls inside the block, never the page.
 * - Commands (`command`) break only at spaces, so a phone shows the whole
 *   command and never "--sco/pe" or half an address. A single word wider than
 *   the block scrolls inside it. The copied text has no extra line.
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
  /** The text is a command: break it at spaces, never inside a word. */
  command?: boolean
}

/**
 * Text that breaks only at its spaces. The parent sets `whitespace-pre`, which
 * by itself never breaks; each `<wbr>` allows a break after the spaces between
 * two words. The spaces a line starts with allow none: a break there would
 * leave an empty line.
 */
export function BreakAtSpaces({ children }: { children: string }) {
  // A mark, not a lookbehind: older Safari has none.
  const parts = children.replace(/(\S +)(?=\S)/g, '$1\u0000').split('\u0000')
  return parts.map((part, i) => (
    <React.Fragment key={i}>
      {i > 0 && <wbr className="whitespace-normal" />}
      {part}
    </React.Fragment>
  ))
}

export function CodeBlock({
  wrap = false,
  command = false,
  className,
  children,
  ...props
}: CodeBlockProps) {
  return (
    <pre
      data-slot="code-block"
      data-wrap={wrap ? '' : undefined}
      data-command={command ? '' : undefined}
      className={cn(
        'min-w-0 overflow-auto font-mono text-xs',
        wrap ? 'whitespace-pre-wrap [overflow-wrap:anywhere]' : 'whitespace-pre',
        className
      )}
      {...props}
    >
      {command && typeof children === 'string' ? (
        <BreakAtSpaces>{children}</BreakAtSpaces>
      ) : (
        children
      )}
    </pre>
  )
}
