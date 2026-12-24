'use client'

/**
 * The targets the organization's exclusions left out of a run, or would
 * leave out of a scan about to start, with the matching rules (RFC-054
 * §6.5): GET /scan-runs/{id} `dispatch.excluded` and the scan preview's
 * `targets.excluded_detail`. A range cut around excluded addresses is listed
 * with how many it lost. Rules link to Scoping > Out of scope.
 */

import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { exclusionReason, OUT_OF_SCOPE_HREF, type ExclusionRuleRef } from '@/lib/exclusion-rule'

export interface ExcludedTargetItem {
  target?: string
  rules?: ExclusionRuleRef[]
  cut?: boolean
  removed_addresses?: number
  web_only?: boolean
}

export function ExcludedTargetsList({
  items: all,
  total: whole = 0,
  webOnly = false,
}: {
  items: ExcludedTargetItem[]
  /** Targets left out whole (the run's count); cut ranges are added. */
  total?: number
  /** List the targets only the web tools of a workflow leave out. */
  webOnly?: boolean
}) {
  const { t } = useTranslation()
  const items = all.filter((i) => !!i.web_only === webOnly)
  const total = webOnly ? items.length : whole
  if (items.length === 0 && total === 0) return null
  const cut = items.filter((i) => i.cut).length
  const count = total + cut
  return (
    <section
      className="space-y-2"
      data-testid={webOnly ? 'web-excluded-targets' : 'excluded-targets'}
    >
      <h4 className="text-sm font-semibold">
        {webOnly
          ? t('scans.excluded.title.web', undefined, { count })
          : count === 1
            ? t('scans.excluded.title.one', '1 target left out by exclusions')
            : t('scans.excluded.title.other', '{count} targets left out by exclusions', { count })}
      </h4>
      {items.length > 0 && (
        <ul className="divide-y rounded-md border text-sm">
          {items.map((i) => (
            <li
              key={`${i.cut ? 'cut' : 'whole'}:${i.target}`}
              className="flex flex-col gap-0.5 px-3 py-2 sm:flex-row sm:items-baseline sm:gap-3"
            >
              <code className="shrink-0 break-all font-mono text-xs">{i.target}</code>
              <span className="min-w-0 flex-1 text-xs text-muted-foreground">
                {i.cut
                  ? t('scans.excluded.cut', 'Range scanned without {count} excluded address(es)', {
                      count: i.removed_addresses ?? 0,
                    })
                  : (i.rules ?? []).map((r) => exclusionReason(t, r)).find(Boolean) ||
                    t('scans.excluded.whole', 'Not scanned')}
              </span>
              <span className="text-xs">
                {(i.rules ?? []).length === 0 ? (
                  <span className="text-muted-foreground">
                    {t('scans.excluded.ruleUnknown', 'Matching rule not recorded')}
                  </span>
                ) : (
                  (i.rules ?? [])
                    .filter((r) => r.pattern)
                    .map((r) => (
                      <Link
                        key={r.id ?? r.pattern}
                        href={OUT_OF_SCOPE_HREF}
                        className="me-2 text-primary hover:underline"
                      >
                        {t('scans.excluded.rule', 'Exclusion {pattern}', {
                          pattern: r.pattern ?? '',
                        })}
                      </Link>
                    ))
                )}
              </span>
            </li>
          ))}
        </ul>
      )}
      {count > items.length && items.length > 0 && (
        <p className="text-xs text-muted-foreground">
          {t('scans.excluded.more', 'The first {shown} are listed.', { shown: items.length })}
        </p>
      )}
    </section>
  )
}
