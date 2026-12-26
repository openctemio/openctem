'use client'

/** Two texts side by side, changed words marked; in a narrow pane one under the other. */

import { useMemo, useState } from 'react'

import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { EmptyState } from '@/features/shared/components/empty-state'
import { STATUS_TONE_BG } from '@/lib/status-colors'
import { cn } from '@/lib/utils'

import { diffLines, foldSame, type DiffRow, type DiffSide } from './lib/line-diff'

const AROUND = 3

function Side({ side, changed, tone }: { side?: DiffSide; changed: boolean; tone: 'old' | 'new' }) {
  const { t } = useTranslation()
  const fill = tone === 'old' ? 'bg-tone-danger-bg' : STATUS_TONE_BG.resolved
  const word = tone === 'old' ? 'bg-destructive/20' : 'bg-success/20'
  return (
    <div
      className={cn(
        'flex min-w-0 gap-3 px-3 font-mono text-dense leading-6',
        changed && side && fill,
        !side && 'bg-muted/40 @max-[45rem]:hidden'
      )}
    >
      <span aria-hidden className="w-8 shrink-0 select-none text-end text-muted-foreground">
        {side?.line}
      </span>
      {side && changed && (
        <span className="sr-only">
          {tone === 'old'
            ? t('components.documents.removedLine', 'Removed line {line}', { line: side.line })
            : t('components.documents.addedLine', 'Added line {line}', { line: side.line })}
        </span>
      )}
      <span className="min-w-0 break-words whitespace-pre-wrap">
        {side?.parts.map((p, i) =>
          p.changed ? (
            <mark key={i} className={cn('rounded-sm text-inherit', word)}>
              {p.text}
            </mark>
          ) : (
            <span key={i}>{p.text}</span>
          )
        )}
      </span>
    </div>
  )
}

function Row({ row }: { row: DiffRow }) {
  return (
    <div className="grid grid-cols-2 @max-[45rem]:grid-cols-1">
      <Side side={row.left} changed={row.kind !== 'same'} tone="old" />
      <div
        className={cn(
          'min-w-0 border-s @max-[45rem]:border-s-0',
          row.kind === 'same' && '@max-[45rem]:hidden'
        )}
      >
        <Side side={row.right} changed={row.kind !== 'same'} tone="new" />
      </div>
    </div>
  )
}

function Folded({ rows }: { rows: DiffRow[] }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  if (open) return rows.map((r, i) => <Row key={i} row={r} />)
  return (
    <div className="border-y bg-muted/40 px-3 py-1">
      <Button variant="ghost" size="sm" onClick={() => setOpen(true)}>
        {t(
          'components.documents.sameLines',
          '{count, plural, one {# same line} other {# same lines}}',
          {
            count: rows.length,
          }
        )}
      </Button>
    </div>
  )
}

/** "+3 lines, -1 line" of a comparison. */
export function useComparison(left: string, right: string) {
  return useMemo(() => diffLines(left, right), [left, right])
}

export function TextCompare({
  diff,
  leftLabel,
  rightLabel,
}: {
  diff: ReturnType<typeof diffLines>
  leftLabel: string
  rightLabel: string
}) {
  const { t } = useTranslation()
  const rows = useMemo(() => foldSame(diff.rows, AROUND), [diff])
  if (diff.added === 0 && diff.removed === 0)
    return (
      <EmptyState
        card={false}
        title={t('components.documents.noDifference', 'Both texts are the same')}
      />
    )
  return (
    <div className="@container min-h-0 flex-1 overflow-auto" data-slot="text-compare">
      <div className="sticky top-0 z-10 grid grid-cols-2 border-b bg-card text-dense font-semibold @max-[45rem]:hidden">
        <span className="truncate px-3 py-1.5">{leftLabel}</span>
        <span className="truncate border-s px-3 py-1.5">{rightLabel}</span>
      </div>
      {rows.map((r, i) =>
        'hidden' in r ? <Folded key={i} rows={r.hidden} /> : <Row key={i} row={r} />
      )}
    </div>
  )
}
