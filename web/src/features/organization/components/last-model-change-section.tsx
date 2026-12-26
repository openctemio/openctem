'use client'

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { PriorityClassBadge } from '@/features/findings/components/priority-class-badge'
import { assetDetailHref } from '@/features/findings/lib/asset-link'
import { SettingsRow, SettingsSection } from '@/features/shared'
import type { PriorityClass } from '@/lib/priority-colors'
import { formatDate, formatNumber } from '@/lib/app-locale'
import { useLastModelChange } from '../api/use-last-model-change'

/**
 * What the newest priority model did to the open findings, and the assets behind it
 * (API docs: architecture/scoring-versions.md, "Counted before the upgrade").
 * Nothing when no finding moved.
 */
export function LastModelChangeSection({ tenantId }: { tenantId: string | undefined }) {
  const { t } = useTranslation()
  const change = useLastModelChange(tenantId)
  if (!change) return null
  const moves = [
    [t('riskScore.modelChange.raised', 'Findings moved up'), change.findings_raised],
    [t('riskScore.modelChange.p0', 'New P0'), change.raised_to_p0],
    [t('riskScore.modelChange.lowered', 'Findings moved down'), change.findings_lowered],
    [t('riskScore.modelChange.deadlines', 'Due dates moved earlier'), change.deadlines_tightened],
  ].filter((m): m is [string, number] => Number(m[1]) > 0)
  if (moves.length === 0) return null
  const more = change.assets_total - change.assets.length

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
    >
      {moves.map(([label, n]) => (
        <SettingsRow key={label} label={label}>
          <span className="tabular-nums">{formatNumber(n)}</span>
        </SettingsRow>
      ))}
      {change.assets.length > 0 && (
        <SettingsRow
          wide
          className="@[45rem]:items-start"
          label={t('riskScore.modelChange.assets', 'Assets that caused it')}
        >
          <ul className="w-full min-w-0 space-y-1 text-sm">
            {change.assets.map((a) => (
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
            {more > 0 && (
              <li className="text-muted-foreground">
                {t('riskScore.modelChange.more', '{count} more assets', { count: more })}
              </li>
            )}
          </ul>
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
