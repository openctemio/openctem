'use client'

import useSWR from 'swr'
import Link from '@/components/link'
import { TriangleAlert } from 'lucide-react'
import { usePathname } from 'next/navigation'
import { Button } from '@/components/ui/button'
import { HEADER_ICON_BUTTON } from '@/components/layout/header-controls'
import { ShellNoticeFrame } from '@/components/layout/main'
import { useTranslation } from '@/context/i18n-provider'
import { formatRelative } from '@/lib/format-date'
import { adminFetcher } from '@console/lib/admin-api/client'
import { codeProblem, feedName, formatSpan, type Translate } from '../lib/feed-status'

/** One open freshness condition (GET /admin/threat-intel/freshness). */
export interface AdminFreshnessCondition {
  key: string
  code: string
  source?: string
  banner: boolean
  as_of?: string
  since: string
  /** The server's English sentence (kept for logs and e-mails). */
  detail: string
  /** The age limit of a data_stale or newest_record_old condition. */
  limit_seconds?: number
  /** The feed's error code for an import_failing or import_refused condition. */
  error_code?: string
  error_params?: Record<string, string>
  failing_since?: string
}

/** The platform's vulnerability data freshness (GET /admin/threat-intel/freshness). */
export interface AdminFeedFreshness {
  stale: boolean
  reasons: string[]
  sources?: string[]
  stale_since?: string
  data_as_of?: string
  checked_at?: string
  conditions: AdminFreshnessCondition[]
}

export const THREAT_INTEL_STATUS_URL = '/system/vulnerability-data'

export interface FreshnessLine {
  key: string
  /** Which feed and what is wrong with its data. */
  what: string
  /** Why, from the feed's last error, when there is one. */
  why?: string
  /** The fix to take. */
  fix?: string
}

/**
 * A banner condition in plain words: the feed, what is wrong with its data
 * and, from an import problem of the same feed, why and the fix.
 */
export function freshnessLines(
  conditions: AdminFreshnessCondition[],
  t: Translate,
  locale?: string
): FreshnessLine[] {
  const problems = conditions.filter(
    (c) => (c.code === 'import_failing' || c.code === 'import_refused') && c.error_code
  )
  return conditions
    .filter((c) => c.banner)
    .map((c) => {
      const source = c.source || 'vulnfeed'
      const feed = feedName(source, t)
      const limit = c.limit_seconds ? formatSpan(c.limit_seconds, t) : ''
      let what: string
      if (c.code === 'newest_record_old') {
        what = t(
          'admin.feedFreshness.newestRecordOld',
          'The newest CVE in the catalog was published {when}, more than {limit} ago: new vulnerabilities are not arriving.',
          { when: formatRelative(c.as_of, '', locale), limit }
        )
      } else if (c.as_of) {
        what = t(
          'admin.feedFreshness.dataOld',
          '{feed}: the newest data is from {when}, older than the limit of {limit}.',
          { feed, when: formatRelative(c.as_of, '', locale), limit }
        )
      } else {
        what = t('admin.feedFreshness.neverLoaded', '{feed}: no data has been loaded yet.', {
          feed,
        })
      }
      const related = problems.find((p) => (p.source || 'vulnfeed') === source)
      if (!related?.error_code) return { key: c.key, what }
      const problem = codeProblem(related.error_code, related.error_params, t)
      return { key: c.key, what, why: problem.message, fix: problem.action }
    })
}

/** The freshness answer, shared by the notice, the header mark and Overview. */
export function useFeedFreshness() {
  return useSWR<AdminFeedFreshness>('/threat-intel/freshness', adminFetcher, {
    refreshInterval: 5 * 60 * 1000,
    revalidateOnFocus: false,
    shouldRetryOnError: false,
  })
}

/**
 * One line on Threat intelligence while the platform's vulnerability data is
 * out of date, not dismissible. It opens to what is wrong per feed, why (the
 * feed's last error) and the fix. Overview says it in "Needs attention" and
 * every other page with a mark in the header (FeedFreshnessMark). Organization
 * users see their own, plainer banner; the administrators are also alerted by
 * email and the alert webhook.
 */
export function FeedFreshnessBanner() {
  const { t, locale } = useTranslation()
  const pathname = usePathname()
  const { data } = useFeedFreshness()
  if (!data?.stale || pathname !== THREAT_INTEL_STATUS_URL) return null
  const lines = freshnessLines(data.conditions, t, locale)
  return (
    <ShellNoticeFrame className="pt-2">
      <details
        className="rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-body"
        data-testid="feed-freshness-banner"
      >
        <summary className="cursor-pointer font-medium">
          <TriangleAlert className="me-2 inline size-4 text-warning" aria-hidden="true" />
          {t(
            'admin.feedFreshness.title',
            'Vulnerability data is out of date: users may not see new vulnerabilities'
          )}
        </summary>
        <ul className="list-disc space-y-1 ps-9 pt-2">
          {lines.length > 0 ? (
            lines.map((l) => (
              <li key={l.key} data-condition={l.key}>
                <span className="font-medium">{l.what}</span>
                {l.why && <span> {l.why}</span>}
                {l.fix && <span className="block">{l.fix}</span>}
              </li>
            ))
          ) : (
            <li>
              {t(
                'admin.feedFreshness.notRunning',
                'The freshness check has not run recently: check that the platform workers are running.'
              )}
            </li>
          )}
        </ul>
      </details>
    </ShellNoticeFrame>
  )
}

/**
 * The same state in the header of the pages that do not say it themselves: a
 * small mark that opens Threat intelligence.
 */
export function FeedFreshnessMark() {
  const { t } = useTranslation()
  const pathname = usePathname()
  const { data } = useFeedFreshness()
  if (!data?.stale || pathname === '/' || pathname === THREAT_INTEL_STATUS_URL) return null
  const label = t('admin.feedFreshness.mark', 'Vulnerability data is out of date')
  return (
    <Button asChild variant="ghost" size="icon" className={HEADER_ICON_BUTTON}>
      <Link
        href={THREAT_INTEL_STATUS_URL}
        aria-label={label}
        title={label}
        data-testid="feed-freshness-mark"
      >
        <TriangleAlert className="text-warning" aria-hidden />
      </Link>
    </Button>
  )
}
