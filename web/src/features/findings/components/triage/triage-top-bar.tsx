'use client'

import { Keyboard, ListOrdered, Undo2, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { formatTotal } from '@/features/shared/lib/capped-count'
import type { TriageProgress } from '../../lib/triage-session'
import { Kbd } from './kbd'

/**
 * The actions of triage mode's page header: Undo last (with what is left to
 * undo), the keys, and Exit back to the list the person came from. All are
 * outline buttons: the page's one filled button is Confirm.
 *
 * Drawn from the first paint (Undo disabled until there is something to
 * undo), so the header never moves when the queue arrives.
 */
export function TriageHeaderActions({
  undoCount,
  busy,
  queueOpen,
  hasQueue,
  queueFailed,
  onUndo,
  onQueue,
  onHelp,
  onExit,
}: {
  undoCount: number
  busy: boolean
  /** The queue sheet is open. */
  queueOpen: boolean
  /** There is a queue to show. */
  hasQueue: boolean
  /** The queue could not be read: no counts are drawn. */
  queueFailed: boolean
  onUndo: () => void
  onQueue: () => void
  onHelp: () => void
  onExit: () => void
}) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid="triage-header-actions">
      <Button
        variant="outline"
        onClick={onUndo}
        disabled={undoCount === 0 || busy}
        aria-keyshortcuts="u"
        data-triage-action="undo"
      >
        <Undo2 aria-hidden />
        {/* A phone has no keys: the short form keeps the three actions on one line. */}
        <span className="max-sm:hidden">{t('findings.triageMode.action.undo', 'Undo last')}</span>
        <Kbd className="max-sm:hidden">u</Kbd>
        {!queueFailed && (
          <span className="font-normal text-muted-foreground tabular-nums max-sm:hidden">
            {t('findings.triageMode.action.undoHint', '{count} to undo', { count: undoCount })}
          </span>
        )}
        <span className="tabular-nums sm:hidden">
          {queueFailed
            ? t('findings.triageMode.action.undo', 'Undo last')
            : t('findings.triageMode.action.undoShort', 'Undo ({count})', { count: undoCount })}
        </span>
      </Button>
      <Button
        variant="outline"
        onClick={onQueue}
        disabled={!hasQueue}
        aria-keyshortcuts="q"
        aria-expanded={queueOpen}
        aria-haspopup="dialog"
        data-triage-action="queue"
      >
        <ListOrdered aria-hidden />
        {t('findings.triageMode.action.queue', 'Queue')}
        <Kbd className="max-sm:hidden">q</Kbd>
      </Button>
      {/* A phone has no keys to list. */}
      <Button
        variant="outline"
        onClick={onHelp}
        aria-keyshortcuts="?"
        data-triage-action="help"
        className="max-sm:hidden"
      >
        <Keyboard aria-hidden />
        {t('findings.triageMode.action.help', 'All keys')}
        <Kbd className="max-sm:hidden">?</Kbd>
      </Button>
      <Button variant="outline" onClick={onExit} aria-keyshortcuts="Escape">
        <X aria-hidden />
        {t('findings.triageMode.exit', 'Exit')}
        {/* i18n-ok: the name printed on the key cap */}
        <Kbd className="max-sm:hidden">Esc</Kbd>
      </Button>
    </div>
  )
}

/**
 * Where the person is: the queue's name, the position in it, what this
 * session decided, and a progress bar, at every width.
 */
export function TriageStatusLine({
  queueLabel,
  progress,
}: {
  queueLabel: string
  progress: TriageProgress | null
}) {
  const { t } = useTranslation()
  const handled = progress ? progress.decided + progress.sentForApproval + progress.skipped : 0
  const pct =
    progress && progress.total > 0 ? Math.min(100, Math.round((handled / progress.total) * 100)) : 0
  const pending = '…'
  return (
    <div className="space-y-2" data-testid="triage-top-bar">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 text-sm max-sm:text-xs">
        <p className="flex min-w-0 items-baseline gap-2">
          {/* A phone keeps the position and the counts on one line: the queue's name is the page's own. */}
          <span className="truncate font-medium max-sm:hidden">{queueLabel}</span>
          <span
            data-testid="triage-position"
            className="text-muted-foreground tabular-nums"
            aria-live="polite"
          >
            {!progress
              ? pending
              : progress.position > 0
                ? t('findings.triageMode.position', '{position} of {total}', {
                    position: progress.position,
                    total: progress.totalCapped
                      ? formatTotal(progress.total, true, t)
                      : progress.total,
                  })
                : t('findings.triageMode.positionDone', '{total} in the queue', {
                    total: progress.total,
                  })}
          </span>
        </p>
        <p className="text-muted-foreground tabular-nums" data-testid="triage-counts">
          {progress ? (
            <>
              <span className="max-sm:hidden">
                {t(
                  'findings.triageMode.counts',
                  '{decided} decided, {sent} sent for approval, {skipped} skipped',
                  {
                    decided: progress.decided,
                    sent: progress.sentForApproval,
                    skipped: progress.skipped,
                  }
                )}
              </span>
              <span className="sm:hidden" data-testid="triage-counts-short">
                {t(
                  'findings.triageMode.countsShort',
                  '{decided} decided, {sent} sent, {skipped} skipped',
                  {
                    decided: progress.decided,
                    sent: progress.sentForApproval,
                    skipped: progress.skipped,
                  }
                )}
              </span>
            </>
          ) : (
            pending
          )}
        </p>
      </div>
      <div
        className="h-1 w-full overflow-hidden rounded bg-muted"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={pct}
        aria-label={t('findings.triageMode.progressLabel', 'Queue progress')}
      >
        <div className="h-full bg-primary" style={{ width: `${pct}%` }} />
      </div>
    </div>
  )
}
