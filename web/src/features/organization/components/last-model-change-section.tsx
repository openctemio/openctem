'use client'

import { useState, type ReactNode } from 'react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { PriorityClassBadge } from '@/features/findings/components/priority-class-badge'
import { assetDetailHref } from '@/features/findings/lib/asset-link'
import { SettingsRow, SettingsSection } from '@/features/shared'
import type { PriorityClass } from '@/lib/priority-colors'
import { formatDate, formatNumber } from '@/lib/app-locale'
import { useLastModelChange } from '../api/use-last-model-change'

/** Assets shown before "Show more". */
const FIRST_ASSETS = 5

/**
 * What the newest priority model did to the open findings, and the assets behind it
 * (API docs: architecture/scoring-versions.md, "Counted before the upgrade").
 * Nothing when no finding moved.
 */
export function LastModelChangeSection({ tenantId }: { tenantId: string | undefined }) {
  const { t } = useTranslation()
  const change = useLastModelChange(tenantId)
  const [all, setAll] = useState(false)
  if (!change) return null
  const p0Label = t('riskScore.modelChange.p0', 'New P0')
  const p0Href = `/findings?${new URLSearchParams({ p0_by_scoring_change: String(change.id), state: 'all' })}`
  const counts: [label: string, n: number, href?: string][] = [
    [t('riskScore.modelChange.raised', 'Findings moved up'), change.findings_raised],
    [p0Label, change.raised_to_p0, p0Href],
    [t('riskScore.modelChange.lowered', 'Findings moved down'), change.findings_lowered],
    [t('riskScore.modelChange.deadlines', 'Due dates moved earlier'), change.deadlines_tightened],
  ]
  const moves = counts.filter(([, n]) => n > 0)
  if (moves.length === 0) return null
  const assets = all ? change.assets : change.assets.slice(0, FIRST_ASSETS)
  const more = change.assets_total - change.assets.length
  let rest: ReactNode = null
  if (all && more > 0) {
    rest = change.limited
      ? t('riskScore.modelChange.moreLimited', 'Only the most urgent are listed.')
      : t('riskScore.modelChange.more', '{count} more assets', { count: more })
  }

  return (
    <SettingsSection
      framed
      id="priority-model-change"
      title={t('riskScore.modelChange.title', 'Priorities changed on {date}', {
        date: formatDate(change.at),
      })}
      description={t(
        'riskScore.modelChange.why',
        'An asset that was reached from the internet now counts as reachable, whatever its exposure says.'
      )}
      meta={
        change.limited &&
        t('riskScore.modelChange.totalsScope', 'Totals for the whole organization.')
      }
    >
      {moves.map(([label, n, href]) => (
        <SettingsRow key={label} label={label}>
          {href ? (
            <Link
              href={href}
              aria-label={`${label}: ${formatNumber(n)}`}
              className="-my-3 -ms-6 py-3 ps-6 tabular-nums text-primary underline-offset-4 hover:underline"
            >
              {formatNumber(n)}
            </Link>
          ) : (
            <span className="tabular-nums">{formatNumber(n)}</span>
          )}
        </SettingsRow>
      ))}
      {change.assets.length > 0 && (
        <SettingsRow
          wide
          className="@[45rem]:items-start"
          label={t('riskScore.modelChange.assets', 'Assets that caused it')}
          hint={change.limited && t('riskScore.modelChange.listScope', 'Assets you can see.')}
        >
          <ul className="w-full min-w-0 space-y-1 text-sm">
            {assets.map((a) => (
              <li key={a.id} className="flex items-center gap-2">
                <PriorityClassBadge
                  priorityClass={a.priority_class as PriorityClass}
                  showTooltip={false}
                />
                <Link
                  href={assetDetailHref(a.id)}
                  className="min-w-0 flex-1 truncate hover:underline"
                  title={a.name}
                >
                  {a.name}
                </Link>
                <span className="shrink-0 tabular-nums text-muted-foreground">
                  {t('riskScore.impact.findingCount', '{count} findings', {
                    count: a.open_findings,
                  })}
                </span>
              </li>
            ))}
          </ul>
          {rest && <p className="w-full text-sm text-muted-foreground">{rest}</p>}
          {change.assets.length > FIRST_ASSETS && (
            <Button
              variant="outline"
              size="sm"
              aria-expanded={all}
              onClick={() => setAll((v) => !v)}
            >
              {all ? t('common.showLess', 'Show less') : t('common.showMore', 'Show more')}
            </Button>
          )}
        </SettingsRow>
      )}
      {!change.finished && (
        <p className="py-3 text-sm text-muted-foreground">
          {t('riskScore.modelChange.running', 'Still running. The numbers can grow.')}
        </p>
      )}
    </SettingsSection>
  )
}
