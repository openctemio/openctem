'use client'

/** What the scan pages say about a scan that chooses its targets by a rule. */

import { DetailField, DetailFieldGrid } from '@/features/shared'
import { useTranslation } from '@/context/i18n-provider'
import { SelectionLine, useSelectionLabels } from '@/features/assets/components/selection'
import type { AssetSelectionDocument } from '@/features/assets/lib/asset-selection'
import type { ScanConfig } from '@/lib/api/scan-types'
import type { ScanRun } from '@/lib/api/scan-workflow-types'
import { formatNumber } from '@/lib/app-locale'
import { Can, Permission } from '@/lib/permissions'
import { toDisplayText } from '@/lib/untrusted-text'
import { formatScanDate } from '../lib/format'

/** "Matched nothing since (date)": no run found an asset for the rule since then. */
export function EmptySelectionNote({ config }: { config: ScanConfig }) {
  const { t } = useTranslation()
  if (!config.asset_selection_empty_since) return null
  return (
    <span className="text-sm text-warning" data-testid="selection-empty-since">
      {t('scans.selection.since', undefined, {
        date: formatScanDate(config.asset_selection_empty_since),
      })}
    </span>
  )
}

/** The rule on the scan's page: its text, what it matches now and who it runs as. */
export function ScanSelectionFacts({ config }: { config: ScanConfig }) {
  const { t } = useTranslation()
  if (!config.asset_selection) return null
  return (
    <span className="block min-w-0 space-y-1 py-1.5" data-testid="scan-selection">
      <Can permission={Permission.AssetsRead} fallback={<RuleText rule={config.asset_selection} />}>
        <SelectionLine selection={config.asset_selection} living />
      </Can>
      {config.created_by_name && (
        <span className="block text-xs text-muted-foreground">
          {t('scans.selection.seenBy', undefined, { name: config.created_by_name })}
        </span>
      )}
      <EmptySelectionNote config={config} />
    </span>
  )
}

function RuleText({ rule }: { rule: AssetSelectionDocument }) {
  const { summary } = useSelectionLabels(false)
  return <span className="block break-words text-dense">{toDisplayText(summary(rule), 400)}</span>
}

/** What a run did with the rule: the rule as it was then, and its numbers. */
export function RunSelectionFacts({ run }: { run: ScanRun }) {
  const { t } = useTranslation()
  const s = run.selection
  if (!s) return null
  const matched = s.matched ?? 0
  return (
    <DetailFieldGrid>
      <DetailField label={t('scans.selection.label')} full>
        <RuleText rule={s.rule as unknown as AssetSelectionDocument} />
        <span className="block text-xs text-muted-foreground" data-testid="run-selection-counts">
          {matched === 0
            ? t('scans.selection.runNone')
            : t(matched === 1 ? 'scans.selection.runOne' : 'scans.selection.runMany', undefined, {
                count: formatNumber(matched),
              })}
        </span>
        {(s.withheld ?? 0) > 0 && (
          <span className="block text-xs text-muted-foreground">
            {t('scans.selection.withheld', undefined, { count: formatNumber(s.withheld ?? 0) })}
          </span>
        )}
        {(s.archived ?? 0) > 0 && (
          <span className="block text-xs text-muted-foreground">
            {t('scans.selection.archived', undefined, { count: formatNumber(s.archived ?? 0) })}
          </span>
        )}
      </DetailField>
    </DetailFieldGrid>
  )
}
