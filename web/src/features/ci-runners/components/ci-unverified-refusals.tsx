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
import { ErrorState, KeyValueList, RelativeTime } from '@/features/shared'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { formatLocalized } from '@/lib/format-date'
import { useUnverifiedRefusals } from '../api/use-ci'
import {
  connectionsOf,
  differenceText,
  explainUnverified,
  isWrongAudience,
} from '../lib/unverified-refusals'
import type { CITrustConfig, CIUnverifiedRefusal } from '../types'
import { CopyButton } from './ci-trust-form'
import { BreakText } from '@/features/shared/components/break-text'
import { EmptyState } from '@/features/shared/components/empty-state'

const HEADING_ID = 'ci-unverified-refusals-heading'

export function CIUnverifiedRefusals({
  canWrite,
  configs,
}: {
  canWrite: boolean
  /** The connections, whose audience a refused job should have asked for. */
  configs: CITrustConfig[]
}) {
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
        <UnverifiedList refusals={list} configs={configs} />
      )}
    </section>
  )
}

/** Refusals, one row for each address, reason and cause. */
export function UnverifiedList({
  refusals,
  configs,
}: {
  refusals: CIUnverifiedRefusal[]
  configs: CITrustConfig[]
}) {
  return (
    <ul className="divide-y rounded-lg border" data-testid="ci-unverified-list">
      {refusals.map((r) => (
        <UnverifiedRow
          key={`${r.issuer}|${r.reason}|${r.cause ?? ''}`}
          refusal={r}
          configs={configs}
        />
      ))}
    </ul>
  )
}

/** The audience a job should ask for: that of each connection on its address. */
function ExpectedAudience({ configs }: { configs: CITrustConfig[] }) {
  const { t } = useTranslation()
  if (configs.length === 0) return null
  return (
    <div className="space-y-1.5" data-testid="ci-expected-audience">
      <p>
        {t(
          'scans.ci.unverified.expected',
          'Use this one in the pipeline (GitLab: id_tokens, aud):'
        )}
      </p>
      {configs.map((c) => (
        <div key={c.id} className="flex flex-wrap items-center gap-2">
          {configs.length > 1 && <span className="font-medium">{c.name}</span>}
          <code className="min-w-0 rounded [overflow-wrap:anywhere] bg-muted px-1.5 py-0.5 text-xs">
            <BreakText>{c.audience ?? ''}</BreakText>
          </code>
          <CopyButton text={c.audience ?? ''} name={configs.length > 1 ? c.name : undefined} />
        </div>
      ))}
    </div>
  )
}

/**
 * What the last refused job sent. Text from outside: shown as text, and the
 * server keeps it only of a token this CI server signed.
 */
function LastToken({ refusal: r }: { refusal: CIUnverifiedRefusal }) {
  const { t } = useTranslation()
  const items = [
    {
      key: 'project',
      label: t('scans.ci.unverified.lastProject', 'Last refused project'),
      value: r.token_repository,
      token: true,
    },
    {
      key: 'audience',
      label: t('scans.ci.unverified.askedFor', 'Audience in its token'),
      value: isWrongAudience(r) ? r.token_audience : '',
      token: true,
    },
  ].filter((i) => !!i.value)
  if (items.length === 0) return null
  return <KeyValueList items={items} data-testid="ci-refused-token" />
}

function UnverifiedRow({
  refusal: r,
  configs,
}: {
  refusal: CIUnverifiedRefusal
  configs: CITrustConfig[]
}) {
  const { t, locale } = useTranslation()
  const { title, fix } = explainUnverified(r, { t })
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
      <LastToken refusal={r} />
      {isWrongAudience(r) && <ExpectedAudience configs={connectionsOf(r, configs)} />}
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
        })}{' '}
        {t('scans.ci.unverified.since', 'since {date}, last', {
          date: formatLocalized(r.first_seen, locale),
        })}{' '}
        <RelativeTime date={r.last_seen} />
      </p>
    </li>
  )
}
