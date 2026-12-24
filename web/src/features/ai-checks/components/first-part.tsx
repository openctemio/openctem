'use client'

/** After the first 500: how the AI's false positives hold when people look. */
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'
import { kindLabel } from '../lib/kinds'
import type { LookedAt } from '../types'

export function FirstPart({ rows }: { rows: LookedAt[] }) {
  const { t } = useTranslation()
  if (rows.length === 0) return null
  return (
    <ul
      className="bg-card divide-y rounded-lg border"
      aria-label={t('aiWork.first.label', 'Likely false positives, by kind')}
    >
      {rows.map((r) => (
        <li key={r.kind} className="flex flex-wrap items-center gap-x-8 gap-y-1 px-4 py-3 text-sm">
          <span className="min-w-0 flex-1 basis-48 font-semibold">{kindLabel(t, r.kind)}</span>
          <span className="tabular-nums">
            {t('aiWork.first.lookedAt', 'Looked at by people: {seen} of {all}', {
              seen: formatNumber(r.looked_at),
              all: formatNumber(r.false_positives),
            })}
          </span>
          <span className={r.overturned > 0 ? 'text-destructive tabular-nums' : 'tabular-nums'}>
            {t('aiWork.first.overturned', 'Were real: {count}', {
              count: formatNumber(r.overturned),
            })}
          </span>
        </li>
      ))}
    </ul>
  )
}
