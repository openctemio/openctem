'use client'

import { useId } from 'react'

import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { useTranslation } from '@/context/i18n-provider'
import { formatNumber } from '@/lib/app-locale'

import type { ActLimit } from '../api/ai-acts'
import {
  type LimitDraft,
  type LimitDrafts,
  limitOf,
  limitSets,
  listedLimits,
} from '../lib/act-limits'
import { ActsFold } from './acts-fold'

const OTHER = 'other'

function useLimitText() {
  const { t } = useTranslation()
  return (key: string): { name: string; hint?: string } => {
    switch (key) {
      case 'work':
        return {
          name: t('mcp.acts.limit.work', 'Changes to findings'),
          hint: t('mcp.acts.limit.work.hint', 'Status, assignee, comments, pentest drafts'),
        }
      case 'outside':
        return {
          name: t('mcp.acts.limit.outside', 'Fix reports and re-checks'),
          hint: t(
            'mcp.acts.limit.outside.hint',
            'Can send traffic to your systems and update tickets'
          ),
        }
      case 'day':
        return {
          name: t('mcp.acts.limit.day', 'All changes in a day'),
          hint: t('mcp.acts.limit.day.hint', 'Both rows above together'),
        }
      default:
        return { name: key.replaceAll('_', ' ') }
    }
  }
}

/** How many findings one application may change for one person. */
export function AIActsLimits({
  limits,
  max,
  drafts,
  onChange,
  disabled,
}: {
  limits: ActLimit[]
  max: number
  drafts: LimitDrafts
  onChange: (key: string, draft: LimitDraft) => void
  disabled: boolean
}) {
  const { t } = useTranslation()
  const text = useLimitText()
  const id = useId()
  const set = Object.keys(limitSets(limits, drafts, max)).length

  const amount = (l: ActLimit, n: number) => {
    if (n === 0) return t('mcp.acts.limit.none', 'No limit')
    return l.per === 'day'
      ? t('mcp.acts.limit.perDay', '{n, plural, one {# finding a day} other {# findings a day}}', {
          n,
        })
      : t(
          'mcp.acts.limit.perHour',
          '{n, plural, one {# finding an hour} other {# findings an hour}}',
          { n }
        )
  }
  const choose = (l: ActLimit, value: string) => {
    if (value !== OTHER) return onChange(l.key, { chosen: Number(value) })
    const now = limitOf(drafts[l.key], max)
    onChange(l.key, { typed: now ? formatNumber(now) : '' })
  }

  return (
    <ActsFold
      title={t('mcp.acts.limits', 'Change limits')}
      summary={
        set > 0
          ? t('mcp.acts.limits.set', '{count} set', { count: set })
          : t('mcp.acts.limits.default', 'Defaults')
      }
    >
      <ul className="-mt-4 divide-y">
        {limits.map((l) => {
          const { name, hint } = text(l.key)
          const draft = drafts[l.key]
          const wrong = limitOf(draft, max) === undefined
          const note = `${id}-${l.key}`
          return (
            <li
              key={l.key}
              className="flex flex-col gap-2 py-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4"
            >
              <div className="min-w-0">
                <p className="text-body font-medium">{name}</p>
                {hint && <p className="text-muted-foreground text-cap">{hint}</p>}
              </div>
              <div className="shrink-0 space-y-2 sm:w-62">
                <Select
                  value={'typed' in draft ? OTHER : String(draft.chosen)}
                  onValueChange={(v) => choose(l, v)}
                  disabled={disabled}
                >
                  <SelectTrigger className="w-full" aria-label={name}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {listedLimits(l).map((n) => (
                      <SelectItem key={n} value={String(n)}>
                        {amount(l, n)}
                      </SelectItem>
                    ))}
                    <SelectItem value={OTHER}>
                      {t('mcp.acts.limit.other', 'Another number')}
                    </SelectItem>
                  </SelectContent>
                </Select>
                {'typed' in draft && (
                  <>
                    <div className="flex items-center gap-2">
                      <Input
                        inputMode="numeric"
                        className="min-w-0 flex-1"
                        aria-label={name}
                        aria-invalid={wrong && draft.typed !== '' ? true : undefined}
                        aria-describedby={wrong ? `${note}-unit ${note}` : `${note}-unit`}
                        value={draft.typed}
                        disabled={disabled}
                        onChange={(e) => onChange(l.key, { typed: e.target.value })}
                      />
                      <span id={`${note}-unit`} className="text-muted-foreground text-cap shrink-0">
                        {l.per === 'day'
                          ? t('mcp.acts.limit.unitDay', 'findings a day')
                          : t('mcp.acts.limit.unitHour', 'findings an hour')}
                      </span>
                    </div>
                    {wrong && (
                      <p
                        id={note}
                        className={
                          draft.typed === ''
                            ? 'text-muted-foreground text-cap'
                            : 'text-destructive text-cap'
                        }
                      >
                        {t('mcp.acts.limit.range', 'Enter a number from 1 to {max}', {
                          max: formatNumber(max),
                        })}
                      </p>
                    )}
                  </>
                )}
              </div>
            </li>
          )
        })}
      </ul>
      <p className="text-muted-foreground text-cap pb-2">
        {t(
          'mcp.acts.limits.note',
          'Counted for each person and application. What you confirm yourself does not count. Whatever you choose, each person has at most 3,600 calls an hour, and re-checks running at once stay limited.'
        )}
      </p>
    </ActsFold>
  )
}
