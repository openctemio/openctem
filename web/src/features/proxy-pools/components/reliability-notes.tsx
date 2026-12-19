'use client'

import { AlertTriangle } from 'lucide-react'

import { useTranslation } from '@/context/i18n-provider'
import { DetailCallout } from '@/features/shared'
import { useNow } from '@/hooks/use-now'

import { reliabilityNotes } from '../lib/health-summary'
import type { ProxyPool } from '../types'

/**
 * What the per-proxy health does not show: jobs that lost hosts to proxy
 * faults, proxies that were quarantined and are back, and a pool with one
 * proxy and so no failover. Nothing when the pool has none of these.
 */
export function ReliabilityNotes({ pool }: { pool: ProxyPool }) {
  const { t } = useTranslation()
  const now = useNow(60_000)
  const n = reliabilityNotes(pool, now)
  if (!n) return null
  const lines: { key: string; text: string }[] = []
  if (n.faultedJobs > 0) {
    lines.push({
      key: 'faulted',
      text: t(
        'proxyPools.reliability.faultedJobs',
        '{faulted} of {total, plural, one {# job} other {# jobs}} in the last {hours, plural, one {# hour} other {# hours}} could not reach some hosts through these proxies.',
        { faulted: n.faultedJobs, total: n.totalJobs, hours: n.windowHours }
      ),
    })
  }
  if (n.recentlyQuarantined > 0) {
    lines.push({
      key: 'quarantined',
      text: t(
        'proxyPools.reliability.recentlyQuarantined',
        '{count, plural, one {# proxy was} other {# proxies were}} taken out for failing in the last {hours, plural, one {# hour} other {# hours}} and {count, plural, one {is} other {are}} back now.',
        { count: n.recentlyQuarantined, hours: n.windowHours }
      ),
    })
  }
  if (n.singleProxy) {
    lines.push({
      key: 'single',
      text: t(
        'proxyPools.reliability.singleProxy',
        'This pool has one proxy, so there is no other to switch to when it fails. Add a second proxy to keep scans running.'
      ),
    })
  }
  const atRisk = n.faultedJobs > 0 || n.recentlyQuarantined > 0
  return (
    <DetailCallout
      tone="warning"
      icon={AlertTriangle}
      title={
        atRisk
          ? t('proxyPools.reliability.titleAtRisk', 'Scans through this pool are missing hosts')
          : t('proxyPools.reliability.titleSingle', 'No failover')
      }
    >
      <ul className="space-y-1" data-testid="pool-reliability-notes">
        {lines.map((l) => (
          <li key={l.key} data-testid={`pool-reliability-${l.key}`}>
            {l.text}
          </li>
        ))}
      </ul>
    </DetailCallout>
  )
}
