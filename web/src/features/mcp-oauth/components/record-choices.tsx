'use client'

import { useCallback, useEffect, useState } from 'react'
import { Loader2 } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import { FieldError } from '@/features/shared/components/forms/field-error'
import { toDisplayText } from '@/lib/untrusted-text'

import { fetchChangeRecords } from '../api/confirmations'
import { type ChangeRecord, type ChangeView, parseRecords } from '../lib/change-view'
import { Fields } from './change-card'

const NAME_CHARS = 240

/**
 * The records of a change where each has its own values, and which of them the
 * person confirms. A critical or exploited record that would close without a
 * fix starts unticked. It needs only the confirmation, so it can stand on any
 * page.
 */
export function useRecordChoices(id: string, digest: string, view: ChangeView | null) {
  const { t } = useTranslation()
  const wanted = view?.by_record ? view : null
  const wantedIds = wanted?.ids?.join() ?? ''
  const [loaded, setLoaded] = useState<{ digest: string; records: ChangeRecord[] } | null>(null)
  const [failed, setFailed] = useState(false)
  /** What the person ticked or unticked by hand. */
  const [picked, setPicked] = useState<Record<string, boolean>>({})
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    if (!wantedIds) return
    let gone = false
    fetchChangeRecords(id).then(
      (got) => {
        if (gone) return
        setLoaded({ digest, records: got })
        // Another version of the change: a tick made before is not a tick on
        // what is shown now; an untick is kept.
        setPicked((p) => Object.fromEntries(Object.entries(p).filter(([, on]) => !on)))
      },
      () => !gone && setFailed(true)
    )
    return () => {
      gone = true
    }
  }, [id, digest, wantedIds, attempt])

  const records =
    wanted && loaded?.digest === digest ? parseRecords(loaded.records, wanted, t) : null
  const isChosen = (r: ChangeRecord) => picked[r.id] ?? !r.careful
  return {
    records,
    /** The list cannot be shown whole, so nothing can be confirmed from it. */
    failed: failed || (wanted !== null && loaded?.digest === digest && records === null),
    isChosen,
    chosen: records?.filter(isChosen).map((r) => r.id) ?? [],
    choose: (ids: string[], on: boolean) =>
      setPicked((p) => ({ ...p, ...Object.fromEntries(ids.map((x) => [x, on])) })),
    retry: useCallback(() => {
      setFailed(false)
      setAttempt((n) => n + 1)
    }, []),
  }
}

export type RecordChoicesState = ReturnType<typeof useRecordChoices>

export function RecordChoices({
  view,
  choices,
  disabled,
}: {
  view: ChangeView
  choices: RecordChoicesState
  disabled?: boolean
}) {
  const { t } = useTranslation()
  const { records, failed, isChosen, chosen, choose, retry } = choices
  if (failed)
    return (
      <div className="space-y-2">
        <FieldError
          id="change-records"
          error={t('mcp.change.listFailed', 'Could not load the list.')}
        />
        <Button variant="outline" size="sm" onClick={retry}>
          {t('common.retry', 'Retry')}
        </Button>
      </div>
    )
  if (!records)
    return (
      <p className="text-muted-foreground flex items-center gap-2 text-sm" aria-busy="true">
        <Loader2 className="size-4 animate-spin" aria-hidden />
        {t('mcp.change.records', 'Records')}
      </p>
    )
  const out = records.length - chosen.length
  const all = out === 0 ? true : chosen.length === 0 ? false : 'indeterminate'
  return (
    <div className="space-y-2" data-slot="record-choices">
      <label className="flex items-center gap-3 px-3 text-sm font-medium">
        <Checkbox
          checked={all}
          disabled={disabled}
          onCheckedChange={(on) =>
            choose(
              records.map((r) => r.id),
              on === true
            )
          }
        />
        {t('mcp.change.chooseAll', '{chosen} of {count} chosen', {
          chosen: chosen.length,
          count: records.length,
        })}
      </label>
      <ul
        className="max-h-80 divide-y overflow-auto rounded-md border"
        aria-label={t('mcp.change.records', 'Records')}
      >
        {records.map((r) => {
          const name = toDisplayText(r.name, NAME_CHARS)
          return (
            <li key={r.id} className="flex items-start gap-3 px-3 py-2 text-sm">
              <Checkbox
                className="mt-0.5"
                checked={isChosen(r)}
                disabled={disabled}
                aria-label={t('mcp.change.choose', 'Choose {name}', { name })}
                onCheckedChange={(on) => choose([r.id], on === true)}
              />
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-start justify-between gap-3">
                  <span className="min-w-0 break-words" translate="no">
                    {name}
                  </span>
                  {r.severity && <SeverityBadge severity={r.severity} variant="inline" />}
                </div>
                {/* Critical is already on the row's severity badge. */}
                {r.careful && r.careful !== r.severity && (
                  <p className="text-warning text-xs font-medium">
                    {t(`mcp.change.careful.${r.careful}`)}
                  </p>
                )}
                <Fields fields={r.fields} kind={view.kind} />
              </div>
            </li>
          )
        })}
      </ul>
      {records.some((r) => r.careful) && (
        <p className="text-muted-foreground text-sm">
          {t('mcp.change.careful.unticked', 'Critical and exploited ones start unticked.')}
        </p>
      )}
      {out > 0 && (
        <p className="text-sm font-medium" role="status">
          {t('mcp.change.notChosen', 'Not ticked, left as they are: {count}', { count: out })}
        </p>
      )}
    </div>
  )
}
