'use client'

/**
 * The middle of the attack surface overview (research/353 D4): what to fix
 * first (the most severe open external exposures, each opening its asset)
 * and whether discovery keeps up (decisions waiting, Certificate Transparency
 * freshness, monitoring settings in a drawer). Every number comes from
 * GET /api/v1/easm/summary; nothing is computed from a page of rows.
 */

import { useSettleSignal } from '@/features/shared/components/settle-group'
import { useState } from 'react'
import Link from '@/components/link'
import { ArrowRight, Globe, Settings2, ShieldCheck } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { Button } from '@/components/ui/button'
import { safeHref } from '@/lib/safe-href'
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { EASMMonitoringCard } from './easm-monitoring-card'
import { EVENT_TYPE_CONFIG, type ExposureEventType } from '@/lib/api/exposure-types'
import { Skeleton } from '@/components/ui/skeleton'
import {
  EmptyState,
  ErrorState,
  KeyValueList,
  RelativeTime,
  SeverityBadge,
  type KeyValueItem,
  type Severity,
} from '@/features/shared'
import { AssetPeekLink } from '@/features/assets/components/asset-peek'
import { useEASMSummary } from '../hooks/use-easm-summary'

const EXPOSURE_TYPE_LABEL: Record<string, [string, string]> = {
  subdomain_discovered: ['easmReview.exposure.subdomainDiscovered', 'Subdomain seen in CT'],
  certificate_expiring: ['easmReview.exposure.certificateExpiring', 'Certificate expiring'],
  certificate_expired: ['easmReview.exposure.certificateExpired', 'Certificate expired'],
  dangling_cname: ['easmReview.exposure.danglingCname', 'Dangling CNAME'],
  dangling_ns: ['easmReview.exposure.danglingNs', 'Dangling delegation'],
  email_security_weak: ['easmReview.exposure.emailSecurityWeak', 'Weak email security'],
  subdomain_takeover: ['easmReview.exposure.subdomainTakeover', 'Subdomain takeover'],
  lookalike_domain: ['easmReview.exposure.lookalikeDomain', 'Lookalike domain'],
  third_party_script_added: ['easmReview.exposure.thirdPartyScriptAdded', 'New third-party script'],
  domain_expiring: ['easmReview.exposure.domainExpiring', 'Domain expiring'],
  domain_expired: ['easmReview.exposure.domainExpired', 'Domain expired'],
  port_open: ['easmReview.exposure.portOpen', 'Open port'],
  service_detected: ['easmReview.exposure.serviceDetected', 'Exposed service'],
}

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info', 'none']

/**
 * The header of a wide overview card whose link shares the title's line: from
 * lg up the link sits right after the title, not across the card from it (a
 * two-thirds card is 1100 px wide at 1920 px, which left the link 800 px
 * from its title).
 */
export const TITLE_LINK_HEADER_CLASS =
  'lg:has-data-[slot=card-action]:grid-cols-[auto_auto] lg:justify-start lg:gap-x-4 lg:*:data-[slot=card-action]:justify-self-start'

/** The attribution review queue page. */
export const EASM_REVIEW_HREF = '/attack-surface/review'

/**
 * The exposure list behind the overview's figures: the same set of types and
 * assets (`surface`), whatever the asset's monitoring state.
 */
export const EASM_EXPOSURES_HREF = '/attack-surface/exposures?surface=true&monitoring=all'

/**
 * The exposure list narrowed to one issue of the "Fix first" list: every
 * asset the issue is open on (the overview row names only the latest).
 */
export function riskGroupHref(title: string | undefined): string {
  return `${EASM_EXPOSURES_HREF}&q=${encodeURIComponent(title ?? '')}`
}

/** The API's severity string as a known severity (unknown → info). */
export function toSeverity(s: string | undefined): Severity {
  return SEVERITIES.includes(s as Severity) ? (s as Severity) : 'info'
}

type T = (key: string, fallback?: string, vars?: Record<string, string | number>) => string

/** The exposure type in words; without a translator the English text. */
export function exposureTypeLabel(type: string, t?: T): string {
  const known = EXPOSURE_TYPE_LABEL[type]
  if (known) return t ? t(known[0], known[1]) : known[1]
  const label = EVENT_TYPE_CONFIG[type as ExposureEventType]?.label
  if (!label) return type.replace(/_/g, ' ')
  return t ? t(`exposures.eventType.${type}`, label) : label
}

/** Open external exposures, most severe first, each with the asset it is on. */
export function EASMTopRisks() {
  const { t } = useTranslation()
  const { summary, isLoading, error, mutate } = useEASMSummary()
  useSettleSignal(isLoading)
  const risks = summary?.top_risks ?? []
  // Open exposures the figures leave out until their asset is confirmed.
  const waitingReview = summary?.exposures?.waiting_review ?? 0

  return (
    <Card className="lg:col-span-2" data-testid="easm-fix-first">
      {/* The link shares the title's line; the description takes the card's
          whole width under both, so a phone never squeezes it beside the link. */}
      <CardHeader className={TITLE_LINK_HEADER_CLASS}>
        <CardTitle className="self-center">
          {t('easmReview.overview.fixFirst', 'Fix first')}
        </CardTitle>
        <CardAction className="row-span-1">
          <Button size="sm" variant="outline" asChild>
            {/* No count here: the list it opens holds every exposure, not only
                the external ones this card counts, so a number would disagree. */}
            <Link href={EASM_EXPOSURES_HREF}>
              {t('easmReview.overview.allExposures', 'All exposures')}
            </Link>
          </Button>
        </CardAction>
        <CardDescription className="col-span-2">
          {t('easmReview.overview.risksHint', 'Open external exposures, most severe first')}
        </CardDescription>
      </CardHeader>
      <CardContent>
        {error ? (
          <ErrorState
            title={t('easmReview.overview.errorTitle', 'the external attack surface')}
            error={error}
            onRetry={() => mutate()}
          />
        ) : isLoading || !summary ? (
          <div className="space-y-2">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : risks.length === 0 && !summary.surface?.total ? (
          // Nothing known to look at is not the same as nothing open.
          <EmptyState
            icon={Globe}
            title={t('easmReview.overview.nothingKnown', 'No external assets yet')}
            description={t(
              'easmReview.overview.nothingKnownHint',
              'Add your domains to the scope to find external risks.'
            )}
            card={false}
          />
        ) : risks.length === 0 ? (
          <EmptyState
            icon={ShieldCheck}
            title={t('easmReview.overview.noRisks', 'No open external risks')}
            description={t(
              'easmReview.overview.noRisksHint',
              'Nothing of medium severity or above is open on the external surface.'
            )}
            card={false}
          />
        ) : (
          <ul className="divide-y" aria-label={t('easmReview.overview.fixFirst', 'Fix first')}>
            {risks.map((r) => (
              <li key={r.id} className="flex items-center gap-3 py-2.5 text-sm">
                <SeverityBadge severity={toSeverity(r.severity)} />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-medium">{r.title}</div>
                  <div className="flex min-w-0 gap-x-3 text-xs text-muted-foreground">
                    <span className="shrink-0">{exposureTypeLabel(r.type ?? '', t)}</span>
                    {r.asset_name && (
                      <AssetPeekLink assetId={r.asset_id} className="truncate text-xs">
                        {r.asset_name}
                      </AssetPeekLink>
                    )}
                    {/* The same issue on several assets is one row: the rest
                        open in the exposure list, narrowed to this issue. */}
                    {(r.assets ?? 0) > 1 && (
                      <Link
                        href={safeHref(riskGroupHref(r.title)) ?? EASM_EXPOSURES_HREF}
                        className="shrink-0 text-primary hover:underline"
                        data-testid="easm-risk-more"
                      >
                        {t('easmReview.overview.moreAssets', '+{count} more', {
                          count: (r.assets ?? 1) - (r.asset_name ? 1 : 0),
                        })}
                      </Link>
                    )}
                  </div>
                </div>
                {r.last_seen && (
                  <RelativeTime
                    date={r.last_seen}
                    past
                    className="hidden shrink-0 text-xs sm:inline"
                  />
                )}
              </li>
            ))}
          </ul>
        )}
        {!error && waitingReview > 0 && (
          <p className="pt-3 text-sm" data-testid="easm-waiting-review">
            <Link
              href={EASM_REVIEW_HREF}
              className="inline-flex items-center gap-1 font-medium text-primary hover:underline"
            >
              {t(
                'easmReview.overview.waitingReview',
                '{count, plural, one {# more exposure on assets waiting for review} other {# more exposures on assets waiting for review}}',
                { count: waitingReview }
              )}
              <ArrowRight className="size-4 shrink-0 rtl:rotate-180" aria-hidden />
            </Link>
          </p>
        )}
      </CardContent>
    </Card>
  )
}

/**
 * Whether discovery keeps up: decisions waiting (with the oldest), names
 * kept passive, and how fresh the Certificate Transparency watch is. The
 * monitoring settings open in a drawer, so the overview reads as a summary.
 */
export function EASMDiscoveryHealth() {
  const { t } = useTranslation()
  const { summary, isLoading, error, mutate } = useEASMSummary()
  const [settingsOpen, setSettingsOpen] = useState(false)
  useSettleSignal(isLoading)
  const a = summary?.attribution
  const m = summary?.monitoring
  const waiting = (a?.needs_review ?? 0) + (a?.candidate ?? 0)
  const items: KeyValueItem[] = summary
    ? [
        {
          key: 'waiting',
          label: t('easmReview.overview.waiting', 'Found, not yet decided'),
          value: (
            <span className="inline-flex flex-wrap items-baseline gap-x-3">
              <span className="tabular-nums">{waiting}</span>
              {waiting > 0 && a?.review_oldest_since && (
                <span className="text-xs text-muted-foreground">
                  {t('easmReview.overview.oldest', 'oldest')}{' '}
                  <RelativeTime date={a.review_oldest_since} className="text-xs" />
                </span>
              )}
            </span>
          ),
        },
        {
          key: 'passive',
          label: t('easmReview.overview.discovered', 'Discovered, passive only until in scope'),
          value: <span className="tabular-nums">{a?.discovered ?? 0}</span>,
        },
        {
          key: 'dependency',
          label: t('easmReview.overview.dependency', 'Dependency or monitor only'),
          value: (
            <span className="tabular-nums">{(a?.dependency ?? 0) + (a?.monitor_only ?? 0)}</span>
          ),
        },
        {
          key: 'ct',
          label: t('easmReview.overview.ctWatched', 'Domains watched in CT logs'),
          value: (
            <span className="inline-flex flex-wrap items-baseline gap-x-3">
              <span className="tabular-nums">{m?.ct_domains_watched ?? 0}</span>
              {(m?.ct_failing ?? 0) > 0 && (
                <span className="text-xs font-medium text-destructive">
                  {t('easmReview.overview.ctFailingN', '{n} failing', { n: m?.ct_failing ?? 0 })}
                </span>
              )}
            </span>
          ),
        },
        {
          key: 'ctOldest',
          label: t('easmReview.overview.ctOldest', 'Oldest CT check'),
          value: m?.ct_oldest_success ? (
            <RelativeTime date={m.ct_oldest_success} />
          ) : (m?.ct_domains_watched ?? 0) > 0 ? (
            t('easmReview.overview.notChecked', 'not checked yet')
          ) : (
            '—'
          ),
        },
      ]
    : []

  return (
    <Card data-testid="easm-discovery-health">
      <CardHeader>
        <CardTitle>{t('easmReview.overview.discoveryHealth', 'Discovery')}</CardTitle>
        <CardDescription>
          {t(
            'easmReview.overview.discoveryHealthHint',
            'What waits for a decision and how fresh the watch is'
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error ? (
          <ErrorState
            title={t('easmReview.overview.errorTitle', 'the external attack surface')}
            error={error}
            onRetry={() => mutate()}
          />
        ) : isLoading || !summary ? (
          <div className="space-y-2">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-5 w-full" />
            ))}
          </div>
        ) : (
          <KeyValueList items={items} />
        )}
        <div className="flex flex-wrap gap-2">
          {waiting > 0 && (
            <Button size="sm" asChild>
              <Link href={EASM_REVIEW_HREF}>
                {t('easmReview.overview.decide', 'Decide {n}', { n: waiting })}
              </Link>
            </Button>
          )}
          <Button size="sm" variant="outline" onClick={() => setSettingsOpen(true)}>
            <Settings2 className="h-4 w-4" aria-hidden />
            {t('easmReview.overview.monitoringSettings', 'Monitoring settings')}
          </Button>
        </div>
      </CardContent>
      <Sheet open={settingsOpen} onOpenChange={setSettingsOpen}>
        <SheetContent className="w-full sm:max-w-2xl">
          <SheetHeader>
            <SheetTitle>
              {t('easmReview.overview.monitoringSettings', 'Monitoring settings')}
            </SheetTitle>
            <SheetDescription>
              {t(
                'easmReview.overview.monitoringSettingsHint',
                'How often discovery and DNS checks run, and which lookups leave your network.'
              )}
            </SheetDescription>
          </SheetHeader>
          <SheetBody>{settingsOpen && <EASMMonitoringCard />}</SheetBody>
        </SheetContent>
      </Sheet>
    </Card>
  )
}

/** The overview's middle row: what to fix first and whether discovery keeps up. */
export function EASMOverview() {
  return (
    <div className="grid gap-5 lg:grid-cols-3">
      <EASMTopRisks />
      <EASMDiscoveryHealth />
    </div>
  )
}
