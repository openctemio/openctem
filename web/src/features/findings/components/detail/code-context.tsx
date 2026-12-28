'use client'

/**
 * The one view of code around a finding: real file line numbers in a gutter,
 * the flagged lines on a tinted row, the surrounding lines dimmer, the tool's
 * token marked inside its line, and a numbered marker per data flow step.
 * Long lines scroll inside the block; on a phone it collapses to the flagged
 * lines with two lines either side and a Show more toggle.
 *
 * The code is untrusted scanner text: shown as React text only, with bidi and
 * control characters made visible (toDisplayBlock).
 */

import * as React from 'react'
import { useTranslation } from '@/context/i18n-provider'
import { useIsMobile } from '@/hooks/use-mobile'
import { TOKEN_CLASSES, tokenize } from '@/lib/code-tokens'
import { toDisplayBlock } from '@/lib/untrusted-text'
import { cn } from '@/lib/utils'
import {
  collapsedWindow,
  fileLineNumbers,
  inRanges,
  lineSegments,
  type CodeMark,
  type LineRange,
  type MarkKind,
} from '../../lib/code-context'
import { detectLanguage } from './code-highlighter'

export type { CodeMark, LineRange, MarkKind }

export interface CodeContextProps {
  /** The text of the window; its first line is file line `startLine`. */
  code: string
  startLine: number
  /** The flagged line range, or several of them. */
  flagged: LineRange | LineRange[]
  marks?: CodeMark[]
  /** Used to pick the highlighting language. */
  path?: string
  /** The code of a leaked secret: `[hidden, N lines]` takes the place of N lines. */
  hiddenBlocks?: boolean
  className?: string
}

const KIND_LABEL: Record<MarkKind, { key: string; fallback: string }> = {
  source: { key: 'findings.dataFlow.type.source', fallback: 'Source' },
  propagation: { key: 'findings.dataFlow.type.intermediate', fallback: 'Propagation' },
  sanitizer: { key: 'findings.dataFlow.type.sanitizer', fallback: 'Sanitizer' },
  sink: { key: 'findings.dataFlow.type.sink', fallback: 'Sink' },
}

const KIND_BADGE: Record<MarkKind, string> = {
  source: 'bg-primary text-primary-foreground',
  propagation: 'bg-secondary text-secondary-foreground',
  sanitizer: 'bg-accent text-accent-foreground',
  sink: 'bg-destructive text-destructive-foreground',
}

function Segment({ text, language, plain }: { text: string; language: string; plain: boolean }) {
  if (plain) return <>{text}</>
  return (
    <>
      {tokenize(text, language).map((tk, i) => (
        <span key={i} className={TOKEN_CLASSES[tk.type]}>
          {tk.value}
        </span>
      ))}
    </>
  )
}

export function CodeContext({
  code,
  startLine,
  flagged,
  marks = [],
  path,
  hiddenBlocks = false,
  className,
}: CodeContextProps) {
  const { t } = useTranslation()
  const isMobile = useIsMobile()
  const [expanded, setExpanded] = React.useState(false)
  const language = detectLanguage(path)
  const ranges = React.useMemo(() => (Array.isArray(flagged) ? flagged : [flagged]), [flagged])
  const lines = React.useMemo(() => code.split(/\r?\n/), [code])

  const numbers = React.useMemo(
    () => fileLineNumbers(lines, startLine, hiddenBlocks),
    [lines, startLine, hiddenBlocks]
  )
  const span = numbers[numbers.length - 1] - startLine + 1
  const collapsed = isMobile ? collapsedWindow(startLine, span, ranges, marks) : null
  const visible = expanded ? null : collapsed
  const canCollapse = collapsed !== null

  return (
    <div className={cn('min-w-0', className)} data-testid="code-context">
      <div className="overflow-x-auto" data-testid="code-context-scroll">
        <div className="w-max min-w-full font-mono text-xs leading-5">
          {lines.map((raw, i) => {
            const n = numbers[i]
            if (visible && (n < visible.from || n > visible.to)) return null
            const hot = inRanges(n, ranges)
            const lineMarks = marks.filter((m) => m.line === n)
            const segments = lineSegments(raw, lineMarks)
            return (
              <div
                key={n}
                data-line={n}
                data-flagged={hot ? 'true' : undefined}
                className={cn(
                  'flex whitespace-pre',
                  hot ? 'bg-primary/10 text-foreground' : 'text-muted-foreground'
                )}
              >
                <span
                  className="sticky start-0 flex shrink-0 select-none items-center gap-1 bg-inherit ps-2 pe-2"
                  dir="ltr"
                >
                  <span className="inline-block w-8 text-end tabular-nums text-muted-foreground">
                    {n}
                  </span>
                  {marks.length > 0 && (
                    <span className="flex w-5 shrink-0 justify-center">
                      {lineMarks
                        .filter((m) => m.label)
                        .map((m) => {
                          const kind = KIND_LABEL[m.kind]
                          return (
                            <span
                              key={`${m.label}-${m.kind}`}
                              data-testid="code-context-marker"
                              aria-label={`${m.label} ${t(kind.key, kind.fallback)}`}
                              className={cn(
                                'inline-flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-cap font-medium',
                                KIND_BADGE[m.kind]
                              )}
                            >
                              {m.label}
                            </span>
                          )
                        })}
                    </span>
                  )}
                </span>
                <span className="pe-3" dir="ltr">
                  {raw === ''
                    ? ' '
                    : segments.map((seg, k) =>
                        seg.marked ? (
                          <mark
                            key={k}
                            data-testid="code-context-token"
                            className="rounded-sm bg-primary/30 px-0.5 text-foreground"
                          >
                            {toDisplayBlock(seg.text)}
                          </mark>
                        ) : (
                          <Segment
                            key={k}
                            text={toDisplayBlock(seg.text)}
                            language={language}
                            plain={!hot}
                          />
                        )
                      )}
                </span>
              </div>
            )
          })}
        </div>
      </div>
      {canCollapse && (
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          className="mt-1 text-xs text-primary hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
        >
          {expanded
            ? t('findings.codeContext.showLess', 'Show less')
            : t('findings.codeContext.showMore', 'Show more')}
        </button>
      )}
    </div>
  )
}
