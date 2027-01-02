'use client'

import { useId } from 'react'
import Link from '@/components/link'

import { SeverityBadge } from '@/components/ui/severity-badge'
import { useTranslation } from '@/context/i18n-provider'
import { BreakText } from '@/features/shared/components/break-text'
import { toDisplayText } from '@/lib/untrusted-text'

import type { ChangeRecord } from '../lib/change-view'

const NAME_CHARS = 240
/** From here on the keyboard can pass the list, which has a link per finding. */
const LONG = 5

/** The pairs by the finding that stays, in the order they were sent. */
function groupPairs(pairs: ChangeRecord[]): { stays: ChangeRecord; closes: ChangeRecord[] }[] {
  const groups = new Map<string, { stays: ChangeRecord; closes: ChangeRecord[] }>()
  for (const closes of pairs) {
    const stays = closes.into
    if (!stays) continue
    const group = groups.get(stays.id)
    if (group) group.closes.push(closes)
    else groups.set(stays.id, { stays, closes: [closes] })
  }
  return [...groups.values()]
}

/**
 * Every pair of a change that folds findings into others: nothing to open and
 * no box that scrolls, so the person passes all of them on the way to the
 * button. A finding that stays is named once, above its duplicates.
 */
export function ChangePairs({ pairs }: { pairs: ChangeRecord[] }) {
  const { t } = useTranslation()
  const id = useId()
  return (
    <div>
      {pairs.length > LONG && (
        <a
          href={`#${id}`}
          className="sr-only text-sm underline underline-offset-4 focus:not-sr-only"
        >
          {t('mcp.change.pair.skip', 'Skip the list')}
        </a>
      )}
      <ul
        className="bg-card divide-y rounded-md border"
        aria-label={t('mcp.change.records', 'Records')}
        data-slot="change-pairs"
      >
        {groupPairs(pairs).map(({ stays, closes }) => (
          <li key={stays.id} className="space-y-1.5 px-3 py-2">
            <p className="text-muted-foreground text-xs">{t('mcp.change.pair.stays', 'Stays')}</p>
            <PairSide record={stays} strong />
            <p className="text-muted-foreground text-xs">
              {t(
                'mcp.change.pair.closes',
                '{count, plural, one {Becomes the duplicate} other {# become duplicates}}',
                { count: closes.length }
              )}
            </p>
            <ul className="space-y-1.5">
              {closes.map((r) => (
                <li key={r.id}>
                  <PairSide record={r} />
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
      <span id={id} tabIndex={-1} />
    </div>
  )
}

/** One finding of a pair: its title with a link, then what tells it apart. */
function PairSide({ record, strong }: { record: ChangeRecord; strong?: boolean }) {
  const { t } = useTranslation()
  return (
    <div className="text-sm">
      <Link
        href={`/findings/${encodeURIComponent(record.id)}`}
        target="_blank"
        className={`[overflow-wrap:anywhere] underline-offset-4 hover:underline ${strong ? 'font-medium' : ''}`}
        translate="no"
      >
        {toDisplayText(record.name, NAME_CHARS)}
      </Link>
      <div className="flex flex-wrap items-center gap-x-3 text-xs">
        {record.severity && <SeverityBadge severity={record.severity} variant="inline" />}
        {record.status && (
          <span>
            {t(`findings.status.${record.status}`, toDisplayText(record.status, NAME_CHARS))}
          </span>
        )}
        {record.place && (
          <span className="text-muted-foreground min-w-0 [overflow-wrap:anywhere]" translate="no">
            <BreakText>{toDisplayText(record.place, NAME_CHARS)}</BreakText>
          </span>
        )}
      </div>
    </div>
  )
}
