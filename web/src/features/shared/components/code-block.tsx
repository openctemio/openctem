/**
 * A block of machine text (commands, config, JSON, a secret value) in the
 * mono font, one way everywhere. Lines never break inside a word: `break-all`
 * cut "tha/t" and "OPENCTE/M_CA" in the sensor install commands.
 *
 * - Files and config (neither prop, the default) keep their lines exactly as
 *   they are copied; a long line scrolls inside the block, never the page.
 * - Commands (`command`) break only at spaces, so a phone shows the whole
 *   command and never "--sco/pe" or half an address. Settings inside a
 *   command ('{"url":...}') also break between their parts and after a "/",
 *   never inside the name of a host; a UUID breaks once. A single part wider than the block
 *   scrolls inside it. The copied text has no extra line.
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

// A mark, not a lookbehind: older Safari has none.
const MARK = '\u0000'
const markAfter = (text: string, after: RegExp) => text.replace(after, `$1${MARK}`)
const AFTER_SPACES = /(\S +)(?=\S)/g
const AFTER_SLASHES = /(\/)(?=[^/])/g
// A UUID alone is wider than a phone: it may break before its last group.
const IN_UUID = /([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-)(?=[0-9a-f]{12})/g

/** The text with a possible line break at each mark. */
function breakAtMarks(marked: string) {
  return marked.split(MARK).map((part, i) => (
    <React.Fragment key={i}>
      {i > 0 && <wbr className="whitespace-normal" />}
      {part}
    </React.Fragment>
  ))
}

/**
 * Text that breaks only at its spaces. The parent sets `whitespace-pre`, which
 * by itself never breaks; each `<wbr>` allows a break after the spaces between
 * two words. The spaces a line starts with allow none: a break there would
 * leave an empty line.
 */
export function BreakAtSpaces({ children }: { children: string }) {
  return breakAtMarks(markAfter(children, AFTER_SPACES))
}

/**
 * An address to copy: it breaks after a "/" and nowhere else, so a phone shows
 * the whole of it. Never between the two of "//". Same parent, same text.
 */
export function BreakAtSlashes({ children }: { children: string }) {
  return breakAtMarks(markAfter(children, AFTER_SLASHES))
}

/** A command: at its spaces, and in settings it holds between their parts. */
function BreakCommand({ children }: { children: string }) {
  const settings = children.replace(/'\{"\S+/g, (s) =>
    markAfter(markAfter(s, /(,|":|\/)(?=[^/])/g), IN_UUID)
  )
  return breakAtMarks(markAfter(settings, AFTER_SPACES))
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
      {command && typeof children === 'string' ? <BreakCommand>{children}</BreakCommand> : children}
    </pre>
  )
}
