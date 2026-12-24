'use client'

import { knownCvss } from '@/lib/scores'
import { Checkbox } from '@/components/ui/checkbox'
import { useTranslation } from '@/context/i18n-provider'
import type { MobileRowSelection } from '@/features/shared/components/data-table'
import { MetaLine } from '@/features/shared/components/text-layout'
import { PriorityBadge } from '@/components/ui/priority-badge'
import { SeverityBadge } from '@/features/shared/components/severity-badge'
import { formatEpssScore } from '@/lib/epss'
import { toDisplayText } from '@/lib/untrusted-text'
import { CveLink } from '../cve-link'
import { headlineFixVersion } from '../../lib/vuln-list'
import type { VulnListItem } from '../../types/list'
import { SignalsCell } from './vuln-list-cells'

/**
 * A vulnerability on a phone. Fixed slots, one fact per element, the same
 * shared badges as the desktop row:
 *
 *   [ ] CVE-2024-3094 ................................... [P1]
 *       Backdoor in xz (two lines at most)
 *       [KEV] [Weaponized] +1        (one line, the rest behind +N)
 *       [Critical] 10.0   EPSS 86.2%   12 assets   Fix 5.6.2
 *
 * The priority slot is always there (a dash when the vulnerability is not
 * prioritised). A tap on the card opens the vulnerability page; the checkbox
 * shows only in select mode.
 */
export function VulnPhoneCard({
  item,
  selection,
  onOpen,
}: {
  item: VulnListItem
  selection: MobileRowSelection
  onOpen: () => void
}) {
  const { t } = useTranslation()
  const fix = headlineFixVersion(item)
  const title = item.title && item.title !== item.cve_id ? toDisplayText(item.title, 160) : ''
  return (
    <div
      data-slot="vuln-card"
      data-state={selection.selected ? 'selected' : undefined}
      className="flex cursor-pointer items-start gap-3 px-3 py-3 hover:bg-muted/50 data-[state=selected]:bg-muted"
      onClick={(e) => {
        if ((e.target as HTMLElement).closest('button, a[href], [role="checkbox"]')) return
        onOpen()
      }}
    >
      {selection.selectable && (
        <Checkbox
          className="mt-0.5 shrink-0"
          checked={selection.selected}
          onCheckedChange={(v) => selection.onSelectedChange(!!v)}
          aria-label={t('vulnPage.list.selectRow', 'Select {cve}', { cve: item.cve_id })}
        />
      )}
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex min-w-0 items-baseline justify-between gap-3">
          <CveLink id={item.cve_id} stopPropagation className="min-w-0 truncate font-medium" />
          <span
            data-slot="vuln-card-priority"
            className="shrink-0"
            aria-label={
              item.worst_priority
                ? t('vulnPage.list.mobile.priority', 'Priority {class}', {
                    class: item.worst_priority,
                  })
                : t('findings.priorityBadge.none', 'Not prioritised')
            }
          >
            <PriorityBadge priorityClass={item.worst_priority || null} />
          </span>
        </div>
        {title && (
          <p data-cut-tooltip title={title} className="line-clamp-2 text-sm text-muted-foreground">
            {title}
          </p>
        )}
        <div data-slot="vuln-card-signals" className="text-meta">
          <SignalsCell item={item} />
        </div>
        <MetaLine
          className="items-center"
          items={[
            <span key="sev" className="inline-flex items-center gap-1.5">
              <SeverityBadge severity={item.severity} />
              {knownCvss(item.cvss_score) !== undefined && (
                <span className="tabular-nums">{knownCvss(item.cvss_score)?.toFixed(1)}</span>
              )}
            </span>,
            <span key="epss" className="tabular-nums">
              {t('vulnPage.list.mobile.epss', 'EPSS {value}', {
                value: formatEpssScore(item.epss_score, 0, '—'),
              })}
            </span>,
            <span key="assets" className="tabular-nums">
              {t('vulnPage.list.mobile.assets', '{count, plural, one {# asset} other {# assets}}', {
                count: item.assets,
              })}
            </span>,
            <span key="fix">
              {fix
                ? t('vulnPage.list.mobile.fix', 'Fix {version}', {
                    version: toDisplayText(fix, 40),
                  })
                : item.has_fix
                  ? t('vulnPage.list.fixKnown', 'Fix known')
                  : t('vulnPage.list.noFix', 'Fix not known')}
            </span>,
          ]}
        />
      </div>
    </div>
  )
}
