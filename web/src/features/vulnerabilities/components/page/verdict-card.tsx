'use client'

import { safeInternalHref } from '@/lib/safe-href'
import { CircleCheck, CircleDashed, CircleHelp, CircleAlert } from 'lucide-react'
import Link from '@/components/link'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { cn } from '@/lib/utils'
import type { CveExposure, ExposureVerdict } from '../../types/exposure'
import { cveFindingsHref } from '../../lib/vuln-page'
import { formatNumber } from '@/lib/app-locale'

const ICON: Record<ExposureVerdict, typeof CircleAlert> = {
  confirmed: CircleAlert,
  possible: CircleHelp,
  not_affected: CircleCheck,
  no_evidence: CircleDashed,
}

const VERDICT_TEXT: Record<ExposureVerdict, string> = {
  confirmed: 'Affected',
  possible: 'Possibly affected',
  not_affected: 'Not affected',
  no_evidence: 'No evidence',
}

const VERDICT_WHY: Record<ExposureVerdict, string> = {
  confirmed:
    'On assets in your scope: a finding confirmed by a check or a person, an accepted risk, or a vulnerable version read from the installed software.',
  possible:
    'Software this vulnerability affects runs on assets in your scope, in a version we cannot read or have not compared yet. Check the version to confirm.',
  not_affected:
    'The affected software runs only in versions outside the vulnerable ranges, or every finding is closed.',
  no_evidence:
    'No finding and no software this vulnerability affects is known on the assets in your scope. A scan or an inventory that covers them would tell.',
}

const VERSION_ONLY_WHY =
  'Only a version number seen from outside (banner, response header, page or fingerprint) matches. A distribution may have fixed it without changing that number. Check the installed version or run the check.'

/** "Are we affected?": the verdict and its three buckets, each with its count. */
export function VerdictCard({ cve, exposure }: { cve: string; exposure: CveExposure }) {
  const { t } = useTranslation()
  const v = exposure.verdict
  const Icon = ICON[v]
  const accepted = exposure.findings.by_status.accepted ?? 0
  const buckets: { key: string; label: string; count: number; note?: string; href?: string }[] = [
    {
      key: 'confirmed',
      label: t('vulnPage.verdict.bucket.openFinding', 'Open finding'),
      count: exposure.assets.impacted,
      href: exposure.assets.impacted > 0 ? cveFindingsHref(cve, { state: 'open' }) : undefined,
    },
    {
      key: 'possible',
      label: t('vulnPage.verdict.bucket.possible', 'Possible'),
      count: exposure.possible.assets,
      note: exposure.possible.products.join(', ') || undefined,
    },
    {
      key: 'not_affected',
      label: t('vulnPage.verdict.bucket.notAffected', 'Not affected'),
      count: exposure.not_affected.assets,
      note: exposure.not_affected.products.join(', ') || undefined,
    },
  ]
  return (
    <Card data-slot="verdict-card" data-verdict={v}>
      <CardHeader className="pb-3">
        <CardTitle>{t('vulnPage.verdict.title', 'Are we affected?')}</CardTitle>
      </CardHeader>
      <CardContent className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
        <div className="flex items-start gap-3">
          <Icon
            className={cn(
              'mt-0.5 h-6 w-6 shrink-0',
              v === 'confirmed' && 'text-destructive',
              v === 'possible' && 'text-warning',
              v !== 'confirmed' && v !== 'possible' && 'text-muted-foreground'
            )}
            aria-hidden
          />
          <div className="min-w-0">
            <p className="font-semibold text-body" data-slot="verdict">
              {t(`vulnPage.verdict.${v}`, VERDICT_TEXT[v])}
            </p>
            <p className="mt-1 text-sm text-muted-foreground">
              {exposure.verdict_basis === 'version_only'
                ? t('vulnPage.verdict.why.versionOnly', VERSION_ONLY_WHY)
                : t(`vulnPage.verdict.why.${v}`, VERDICT_WHY[v])}
            </p>
            {/* No open finding: the accepted ones are why the answer is "Affected". */}
            {v === 'confirmed' && exposure.findings.active === 0 && accepted > 0 && (
              <Link
                href={safeInternalHref(cveFindingsHref(cve, { status: 'accepted' })) ?? '/findings'}
                className="mt-1 inline-block text-sm text-muted-foreground hover:text-foreground hover:underline"
              >
                {t('vulnPage.status.accepted', 'Accepted')}{' '}
                <b className="font-semibold tabular-nums text-foreground">
                  {formatNumber(accepted)}
                </b>
              </Link>
            )}
          </div>
        </div>
        <ul
          className="grid grid-cols-3 gap-2"
          aria-label={t('vulnPage.verdict.buckets', 'Assets by answer')}
        >
          {buckets.map((b) => {
            const body = (
              <>
                <span className="block text-xs text-muted-foreground">{b.label}</span>
                <span
                  className={cn(
                    'block text-figure tabular-nums',
                    b.count === 0 && 'text-muted-foreground'
                  )}
                >
                  {formatNumber(b.count)}
                </span>
                <span className="block text-xs text-muted-foreground">
                  {t('vulnPage.verdict.assets', '{count, plural, one {asset} other {assets}}', {
                    count: b.count,
                  })}
                </span>
                {b.note && (
                  <span
                    className="mt-0.5 block truncate text-xs text-muted-foreground"
                    title={b.note}
                  >
                    {b.note}
                  </span>
                )}
              </>
            )
            return (
              <li key={b.key} className="min-w-0">
                {b.href ? (
                  <Link
                    href={safeInternalHref(b.href) ?? '/findings'}
                    className="block h-full rounded-md border px-3 py-2 transition-colors hover:bg-accent/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {body}
                  </Link>
                ) : (
                  <div className="h-full rounded-md border px-3 py-2">{body}</div>
                )}
              </li>
            )
          })}
        </ul>
      </CardContent>
    </Card>
  )
}
