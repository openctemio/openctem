'use client'

import { useRef } from 'react'
import { TriangleAlert } from 'lucide-react'
import { useTranslation } from '@/context/i18n-provider'
import { PAGE_GUTTER } from '@/components/layout/main'
import { useCornerBar } from '@/components/ui/corner-clearance'
import { cn } from '@/lib/utils'
import { useBootstrapPending } from '@/context/bootstrap-provider'
import { useDocsHref } from '@/context/brand-provider'
import { DOCS } from '@/lib/docs-links'
import { formatLocalized, formatRelative } from '@/lib/format-date'
import { useSettleSignal } from '@/features/shared/components/settle-group'
import { useFeedFreshness } from '../hooks/use-feed-freshness'

/**
 * Shown to every signed-in user while the platform's vulnerability data is
 * older than its limit: new vulnerabilities may be missing from findings and
 * alerts. It cannot be dismissed; it goes away when the data is current
 * again. The platform administrators are alerted by the server.
 *
 * It answers after the page has drawn (its own request, after the session
 * bootstrap), and nothing on a page may move once drawn: so it comes after
 * the page's content, at the foot of the scrolling page area. Room added at
 * the end moves nothing above it, so no title, toolbar or row shifts at any
 * width. It is sticky to the bottom edge so it stays in view; as its own
 * height is part of the page's end, the last element can always be scrolled
 * clear above it. It sits under the pages' own sticky bottom action bars
 * (z-index 10 to 20) and under every sheet and dialog (50), so it never
 * covers an action. It keeps the page's gutter and column
 * (`page-notice-frame`), so it lines up with the page above it.
 */
export function FeedFreshnessBanner() {
  const { t, locale } = useTranslation()
  // After the session bootstrap, like the other shell banners, so the shell
  // does not ask in parallel with it.
  const bootstrapPending = useBootstrapPending()
  const docsHref = useDocsHref()
  const { freshness } = useFeedFreshness(!bootstrapPending)
  const barRef = useRef<HTMLDivElement>(null)
  useCornerBar(barRef, freshness?.stale === true)
  if (!freshness?.stale) return null

  let what: string
  // Nothing was ever loaded: the message then says whom to ask and where the
  // steps are. It names nothing about this installation.
  let neverLoaded = false
  if (freshness.stale_since) {
    what = t(
      'threatIntel.freshness.banner.stale',
      'Vulnerability data is out of date: the newest data is from {when}.',
      { when: formatRelative(freshness.stale_since, '', locale) }
    )
  } else if (freshness.reasons.length === 1 && freshness.reasons[0] === 'check_not_running') {
    what = t(
      'threatIntel.freshness.banner.unknown',
      'The platform has not been able to check its vulnerability data recently.'
    )
  } else {
    neverLoaded = true
    what = t(
      'threatIntel.freshness.banner.neverLoaded',
      'Vulnerability data has not been loaded yet.'
    )
  }

  const which = (freshness.sources ?? []).map((src) => dataName(src, t))

  return (
    <div
      ref={barRef}
      className={cn('sticky bottom-0 z-[5] bg-background py-2', PAGE_GUTTER)}
      data-slot="shell-notice"
      role="region"
      aria-label={t('threatIntel.freshness.banner.region', 'Vulnerability data status')}
    >
      <div data-slot="page-notice-frame">
        <div
          role="alert"
          data-testid="feed-freshness-banner"
          className="flex items-start gap-3 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm shadow-sm"
        >
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          <p
            className="min-w-0 flex-1 break-words"
            title={
              freshness.stale_since
                ? formatLocalized(freshness.stale_since, locale, { time: true })
                : undefined
            }
          >
            {what}{' '}
            {which.length > 0 &&
              t('threatIntel.freshness.banner.which', 'Affected: {list}.', {
                list: which.join(', '),
              }) + ' '}
            {neverLoaded ? (
              <>
                {t(
                  'threatIntel.freshness.banner.askAdmin',
                  'New vulnerabilities may not be shown. Ask your platform administrator to load it.'
                )}{' '}
                <a
                  href={docsHref(DOCS.operations.vulnFeed)}
                  target="_blank"
                  rel="noreferrer"
                  className="font-medium underline underline-offset-4"
                >
                  {t('threatIntel.freshness.banner.setupGuide', 'Setup guide')}
                </a>
              </>
            ) : (
              t(
                'threatIntel.freshness.banner.impact',
                'New vulnerabilities may not be shown. The platform administrators have been told.'
              )
            )}
          </p>
        </div>
      </div>
    </div>
  )
}

/** The plain name of a feed's data, for users who do not know feed names. */
function dataName(
  source: string,
  t: (key: string, fallback: string, params?: Record<string, string | number>) => string
): string {
  switch (source) {
    case 'vulnfeed':
      return t('threatIntel.freshness.data.vulnfeed', 'the vulnerability catalog (CVEs)')
    case 'kev':
      return t('threatIntel.freshness.data.kev', 'the known exploited list (CISA KEV)')
    case 'epss':
      return t('threatIntel.freshness.data.epss', 'the exploit likelihood scores (EPSS)')
    default:
      return source
  }
}

/**
 * "Data as of <date>" for pages that list new vulnerabilities: when the
 * vulnerability data they are built on was published. Says so when the data
 * is out of date.
 */
export function FeedDataAsOf({ className }: { className?: string }) {
  const { t, locale } = useTranslation()
  const { freshness, isLoading } = useFeedFreshness()
  // A page header that carries it inside a ListSettle shows once, with it.
  useSettleSignal(isLoading)
  if (!freshness?.data_as_of) return null
  const when = formatLocalized(freshness.data_as_of, locale, { time: true })
  return (
    <span className={className} data-testid="feed-data-as-of">
      {freshness.stale
        ? t('threatIntel.freshness.dataAsOfStale', 'Data as of {when} (out of date)', { when })
        : t('threatIntel.freshness.dataAsOf', 'Data as of {when}', { when })}
    </span>
  )
}
