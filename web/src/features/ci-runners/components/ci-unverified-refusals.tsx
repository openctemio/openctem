'use client'

/**
 * Tokens refused before verification (api RFC-051): a job whose token names
 * an issuer no connection uses, whose issuer's keys could not be fetched, or
 * whose token did not verify is refused before any connection's rules run,
 * so it never appears under Recent refused pipelines. The job log only says
 * the token was not accepted; this list says why and what fixes it.
 * CI write only (the API refuses anyone else).
 */

import { ShieldAlert } from 'lucide-react'
import { ErrorState, RelativeTime } from '@/features/shared'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useTenant } from '@/context/tenant-provider'
import { useUnverifiedRefusals } from '../api/use-ci'
import { defaultAudience } from '../lib/ci'
import { differenceText, explainUnverified } from '../lib/unverified-refusals'
import type { CIUnverifiedRefusal } from '../types'
import { EmptyState } from '@/features/shared/components/empty-state'

const HEADING_ID = 'ci-unverified-refusals-heading'

export function CIUnverifiedRefusals({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useUnverifiedRefusals({ enabled: canWrite })
  if (!canWrite) return null
  const list = data?.data ?? []
  return (
    <section
      aria-labelledby={HEADING_ID}
      className="space-y-2"
      data-testid="ci-unverified-refusals"
    >
      <h3 id={HEADING_ID} className="flex items-center gap-2 text-sm font-medium">
        <ShieldAlert className="size-4 text-muted-foreground" aria-hidden />
        {t('scans.ci.unverified.title', 'Tokens refused before verification')}
      </h3>
      <p className="text-sm text-muted-foreground">
        {t(
          'scans.ci.unverified.description',
          'Jobs whose token could not be checked against any connection: an unknown address, signing keys the platform could not fetch, or a token that did not verify. The job log only says the token was not accepted; the reason and the fix are here.'
        )}
      </p>
      {error ? (
        <ErrorState
          title={t('scans.ci.unverified.title', 'Tokens refused before verification')}
          error={error}
          onRetry={() => mutate()}
        />
      ) : isLoading ? (
        <Skeleton className="h-16 w-full" />
      ) : list.length === 0 ? (
        <EmptyState
          card={false}
          title={t('scans.ci.unverified.none', 'No token was refused before verification')}
          data-testid="ci-unverified-none"
        />
      ) : (
        <ul className="divide-y rounded-lg border" data-testid="ci-unverified-list">
          {list.map((r) => (
            <UnverifiedRow key={`${r.issuer}|${r.reason}|${r.cause ?? ''}`} refusal={r} />
          ))}
        </ul>
      )}
    </section>
  )
}

function UnverifiedRow({ refusal: r }: { refusal: CIUnverifiedRefusal }) {
  const { t } = useTranslation()
  const { currentTenant } = useTenant()
  const { title, fix } = explainUnverified(r, {
    audience: defaultAudience(currentTenant?.id ?? '<organization id>'),
    t,
  })
  const diff = r.reason === 'no_configuration' ? differenceText(r.difference, t) : ''
  const issuer = r.issuer || t('scans.ci.unverified.noIssuerShown', 'an address that is not https')
  return (
    <li className="space-y-1 p-3 text-sm" data-testid="ci-unverified-row">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">{title}</Badge>
        <span className="min-w-0 break-all font-mono" title={issuer}>
          {issuer}
        </span>
      </div>
      <p>{fix}</p>
      {r.nearest_issuer && diff && (
        <p className="text-muted-foreground" data-testid="ci-unverified-nearest">
          {t(
            'scans.ci.unverified.nearest',
            'The closest connection uses {nearest}; the two differ in {difference}.',
            { nearest: r.nearest_issuer, difference: diff }
          )}
        </p>
      )}
      <p className="text-muted-foreground">
        {t('scans.ci.unverified.count', '{count, plural, one {# time} other {# times}}', {
          count: r.count ?? 0,
        })}
        {', '}
        {t('scans.ci.unverified.lastSeen', 'last')} <RelativeTime date={r.last_seen} />
        {', '}
        {t('scans.ci.unverified.firstSeen', 'first')} <RelativeTime date={r.first_seen} />
      </p>
    </li>
  )
}
