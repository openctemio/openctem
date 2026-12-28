'use client'

import { useMemo } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { TEXT_LINK_CLASS } from '@/components/ui/text-link-class'
import { useTranslation } from '@/context/i18n-provider'
import { ExposureBadge } from '@/features/assets/components/classification-badges'
import { OpenFindingsCell } from '@/features/assets/components/service-cells'
import type { ExposureLevel } from '@/features/assets/types/asset.types'
import { PriorityClassBadge } from '@/features/findings/components/priority-class-badge'
import { assetDetailHref } from '@/features/findings/lib/asset-link'
import {
  DataTable,
  ErrorState,
  MetricStrip,
  SettingsBlock,
  SettingsSection,
  type MetricStripItem,
} from '@/features/shared'
import type { PriorityClass } from '@/lib/priority-colors'
import { formatDate, formatNumber } from '@/lib/app-locale'
import { useLastModelChange } from '../api/use-last-model-change'
import type { LastModelChangeResponse } from '../types/settings.types'

type ChangeAsset = NonNullable<LastModelChangeResponse['change']>['assets'][number]

/** The asset list with the condition of the assets behind the change: reached, not public, with findings. */
const ALL_ASSETS_HREF = `/assets?${new URLSearchParams({
  internet_facing: 'true',
  has_findings: 'true',
  exposures: 'restricted,private,isolated,unknown',
})}`

/**
 * What the newest priority model did to the open findings, and the assets behind it
 * (API docs: architecture/scoring-versions.md, "Counted before the upgrade").
 * Nothing when no finding moved; a failed read says so.
 */
export function LastModelChangeSection({ tenantId }: { tenantId: string | undefined }) {
  const { t } = useTranslation()
  const { change, error, retry } = useLastModelChange(tenantId)
  const columns = useMemo<ColumnDef<ChangeAsset>[]>(
    () => [
      {
        id: 'priority',
        meta: { kind: 'priority' },
        header: t('findings.columns.priority', 'Priority'),
        enableSorting: false,
        cell: ({ row }) => (
          <PriorityClassBadge
            priorityClass={row.original.priority_class as PriorityClass}
            showTooltip={false}
          />
        ),
      },
      {
        id: 'asset',
        meta: { kind: 'name', primary: true },
        header: t('riskScore.modelChange.asset', 'Asset'),
        enableSorting: false,
        cell: ({ row }) => (
          <Link
            href={assetDetailHref(row.original.id)}
            className="block truncate font-medium hover:underline"
            title={row.original.name}
          >
            {row.original.name}
          </Link>
        ),
      },
      {
        id: 'findings',
        meta: { kind: 'number' },
        header: t('assets.col.openFindings', 'Open findings'),
        enableSorting: false,
        cell: ({ row }) => (
          <OpenFindingsCell assetId={row.original.id} count={row.original.open_findings} />
        ),
      },
      {
        id: 'exposure',
        meta: { kind: 'status' },
        header: t('riskScore.modelChange.exposure', 'Recorded exposure'),
        enableSorting: false,
        cell: ({ row }) => <ExposureBadge exposure={row.original.exposure as ExposureLevel} />,
      },
    ],
    [t]
  )
  if (!change && error) {
    const title = t('riskScore.modelChange.titlePlain', 'Priority changes')
    return (
      <SettingsSection framed id="priority-model-change" title={title}>
        <ErrorState title={title} error={error} onRetry={retry} />
      </SettingsSection>
    )
  }
  if (!change) return null
  const p0Query = new URLSearchParams({
    p0_by_scoring_change: String(change.id),
    practice: 'all',
    state: 'all',
  })
  const figures: MetricStripItem[] = [
    {
      key: 'raised',
      label: t('riskScore.modelChange.raised', 'Findings moved up'),
      value: change.findings_raised,
    },
    {
      key: 'p0',
      label: t('riskScore.modelChange.p0', 'New P0'),
      // The one figure of the row with a list, so it looks like a link at rest.
      value:
        change.raised_to_p0 > 0 ? (
          <span className={TEXT_LINK_CLASS.inline}>{formatNumber(change.raised_to_p0)}</span>
        ) : (
          0
        ),
      href: change.raised_to_p0 > 0 ? `/findings?${p0Query}` : undefined,
    },
    {
      key: 'lowered',
      label: t('riskScore.modelChange.lowered', 'Findings moved down'),
      value: change.findings_lowered,
    },
    {
      key: 'deadlines',
      label: t('riskScore.modelChange.deadlines', 'Due dates moved earlier'),
      value: change.deadlines_tightened,
    },
  ]
  if (figures.every((f) => f.value === 0)) return null
  const assetsTitle = t('riskScore.modelChange.assets', 'Assets that caused it')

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
      <SettingsBlock divider={false}>
        {/* metric-error-ok: a failed read is told above, in place of the figures */}
        <MetricStrip items={figures} />
        {!change.finished && (
          <p className="text-cap text-muted-foreground">
            {t('riskScore.modelChange.running', 'Still running. The numbers can grow.')}
          </p>
        )}
        {change.assets.length > 0 && (
          <>
            <div className="pt-2">
              <h3 className="text-body font-medium">{assetsTitle}</h3>
              {change.limited && (
                <p className="text-cap text-muted-foreground">
                  {t('riskScore.modelChange.listScope', 'Assets you can see.')}
                </p>
              )}
            </div>
            <DataTable
              columns={columns}
              data={change.assets}
              getRowId={(a) => a.id}
              caption={assetsTitle}
              error={error}
              onRetry={retry}
              showToolbar={false}
              showSearch={false}
              showColumnToggle={false}
              showPagination={false}
            />
            {change.assets_total > change.assets.length && (
              <Button variant="outline" size="sm" className="self-start" asChild>
                <Link href={ALL_ASSETS_HREF}>
                  {change.limited
                    ? t('riskScore.modelChange.seeAllYours', 'See all')
                    : t(
                        'riskScore.modelChange.seeAll',
                        'See all {count, plural, one {# asset} other {# assets}}',
                        {
                          count: change.assets_total,
                        }
                      )}
                </Link>
              </Button>
            )}
          </>
        )}
      </SettingsBlock>
    </SettingsSection>
  )
}
