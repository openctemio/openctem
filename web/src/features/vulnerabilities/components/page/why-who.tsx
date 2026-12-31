'use client'

import { toolDisplayLabel } from '@/lib/tool-display-name'
import { ArrowUpCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { useTranslation } from '@/context/i18n-provider'
import type { CveExposure, CveExposureUpgrade } from '../../types/exposure'
import { share } from '../../lib/vuln-page'
import { formatNumber } from '@/lib/app-locale'
import { EmptyState } from '@/features/shared/components/empty-state'

/**
 * "Why": the installed package versions the active findings name, the fix
 * each needs, and the upgrade path per product ("upgrade X to 2.4.7: fixes
 * N findings on M assets"), with one remediation task for it.
 */
export function WhyCard({
  exposure,
  onCreateTask,
}: {
  exposure: CveExposure
  /** Opens a task for this upgrade; undefined when the caller may not create one. */
  onCreateTask?: (upgrade: CveExposureUpgrade) => void
}) {
  const { t } = useTranslation()
  const { components, upgrades, findings } = exposure
  // This card speaks of open findings only: why it is empty depends on them.
  const empty =
    findings.total === 0
      ? {
          title: t('vulnPage.why.noFindingTitle', 'No finding of this vulnerability'),
          text: t(
            'vulnPage.why.noFinding',
            'The affected package and its fix show here once a finding names it.'
          ),
        }
      : findings.active === 0
        ? {
            title: t('vulnPage.why.closedTitle', 'No open finding left'),
            text: t(
              'vulnPage.why.closed',
              'Every finding of this vulnerability is closed. The timeline says when.'
            ),
          }
        : {
            title: t('vulnPage.why.noneTitle', 'No installed package named'),
            text: t(
              'vulnPage.why.none',
              'The findings name no installed package. The scanners that reported them check the service or host, not a package version.'
            ),
          }
  return (
    <Card data-slot="why-card" className="min-w-0">
      <CardHeader className="pb-3">
        <CardTitle>{t('vulnPage.why.title', 'Why: affected software')}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {components.length === 0 ? (
          <EmptyState card={false} title={empty.title} description={empty.text} />
        ) : (
          <div className="-mx-6 overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="ps-6">{t('vulnPage.why.col.package', 'Package')}</TableHead>
                  <TableHead className="hidden sm:table-cell">
                    {t('vulnPage.why.col.version', 'Version')}
                  </TableHead>
                  <TableHead>{t('vulnPage.why.col.fixed', 'Fixed in')}</TableHead>
                  <TableHead className="pe-6 text-end">
                    {t('vulnPage.why.col.assets', 'Assets')}
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {components.map((c) => (
                  <TableRow key={`${c.product_id}:${c.version}`}>
                    <TableCell className="max-w-[14rem] ps-6">
                      <span className="block truncate font-mono text-xs" title={c.purl || c.name}>
                        {c.purl ? c.purl.replace(/@[^@]*$/, '') : c.name}
                      </span>
                      <span className="block truncate font-mono text-xs text-muted-foreground sm:hidden">
                        {c.version || t('vulnPage.why.unknownVersion', 'unknown')}
                      </span>
                    </TableCell>
                    <TableCell className="hidden font-mono text-xs sm:table-cell">
                      {c.version || t('vulnPage.why.unknownVersion', 'unknown')}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-success">
                      {c.recommended_fix || (
                        <span className="font-sans text-muted-foreground">
                          {t('vulnPage.why.noFix', 'Fix not known')}
                        </span>
                      )}
                    </TableCell>
                    <TableCell className="pe-6 text-end tabular-nums">
                      {formatNumber(c.assets)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        {upgrades.length > 0 && (
          <ul className="space-y-2" aria-label={t('vulnPage.why.upgrades', 'Upgrade path')}>
            {upgrades.map((u) => (
              <li
                key={u.product_id}
                data-slot="upgrade"
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2"
              >
                <span className="flex min-w-0 items-start gap-2 text-sm">
                  <ArrowUpCircle
                    className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground"
                    aria-hidden
                  />
                  <span className="min-w-0">
                    <span className="font-medium">
                      {t('vulnPage.why.upgradeTo', 'Upgrade {name} to {version}', {
                        name: u.name,
                        version: u.target,
                      })}
                    </span>
                    <span className="block text-xs text-muted-foreground">
                      {t(
                        'vulnPage.why.upgradeFixes',
                        'Fixes {findings, plural, one {# finding} other {# findings}} on {assets, plural, one {# asset} other {# assets}}',
                        { findings: u.fixes_findings, assets: u.on_assets }
                      )}
                      {u.major_change && (
                        <> {t('vulnPage.why.major', '(a major version change)')}</>
                      )}
                      {u.no_fix_findings > 0 && (
                        <>
                          {' '}
                          {t('vulnPage.why.noFixCount', '{count} more with fix not known', {
                            count: u.no_fix_findings,
                          })}
                        </>
                      )}
                    </span>
                  </span>
                </span>
                {onCreateTask && (
                  <Button size="sm" variant="outline" onClick={() => onCreateTask(u)}>
                    {t('vulnPage.why.createTask', 'Create task')}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  )
}

/** "Who found it": per tool, the impacted assets it reported, and single-source assets. */
export function WhoCard({ exposure }: { exposure: CveExposure }) {
  const { t } = useTranslation()
  const { sources, assets, single_source_assets: single } = exposure
  const base = Math.max(assets.impacted, 1)
  return (
    <Card data-slot="who-card" className="min-w-0">
      <CardHeader className="pb-3">
        <CardTitle>{t('vulnPage.who.title', 'Who found it')}</CardTitle>
        <CardDescription>{t('vulnPage.who.hint', 'Source coverage')}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        {sources.length === 0 ? (
          <EmptyState
            card={false}
            title={t('vulnPage.who.none', 'No open findings, so no source to show')}
          />
        ) : (
          <ul className="space-y-2">
            {sources.map((s) => {
              const pct = share(s.assets, base)
              return (
                <li key={`${s.source}:${s.name}`} className="flex items-center gap-3">
                  <span
                    className="h-1.5 w-16 shrink-0 overflow-hidden rounded-full bg-muted"
                    role="img"
                    aria-label={t('vulnPage.who.share', '{count} of {total} assets', {
                      count: s.assets,
                      total: assets.impacted,
                    })}
                  >
                    <span
                      className="block h-full bg-muted-foreground"
                      style={{ width: `${pct}%` }}
                    />
                  </span>
                  <span className="min-w-0 truncate">{toolDisplayLabel(s.name, t)}</span>
                  <span className="ms-auto shrink-0 text-xs tabular-nums text-muted-foreground">
                    {t('vulnPage.who.ofAssets', '{count} of {total} assets', {
                      count: formatNumber(s.assets),
                      total: formatNumber(assets.impacted),
                    })}
                  </span>
                </li>
              )
            })}
          </ul>
        )}
        {single > 0 && (
          <p className="text-xs text-muted-foreground">
            {t(
              'vulnPage.who.single',
              '{count, plural, one {# asset was} other {# assets were}} found by one source only.',
              { count: single }
            )}
          </p>
        )}
      </CardContent>
    </Card>
  )
}
