'use client'

/**
 * Attack surface › Review (research/117, research/274) as a decision queue,
 * the same shared `DecisionQueue` as Assets › Needs attention: the scope
 * decisions that wait for a person as one reasons list, the selected
 * reason's rows beside it with that reason's actions.
 *
 * Reasons (work, fixed order): addresses behind in-scope names (with "Is
 * this network yours?"), names found outside every entry (suggested rules),
 * confirmed assets no entry covers, then the waiting names by the rule that
 * queued them. Views, always listed: every waiting name, and Not ours (the
 * undo list). Reasons at 0 fold into "All clear".
 *
 * The address holds the reason as `?reason=<id>`. Old links keep working:
 * `?all=1` opens the waiting names, `?tab=rejected` opens Not ours, and
 * `?reason=<rule>` opens that rule's names (an unknown rule is listed at 0).
 *
 * Every read is the caller's own data scope on the server
 * (GET /easm/suggestions, /easm/summary, /easm/candidates); every decision is
 * checked again there (assets:write, scope:write, audit, Undo).
 */

import { useCallback, useMemo, useState } from 'react'
import { Ban, Globe, Inbox, ListChecks, Network, Tags } from 'lucide-react'
import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import {
  DecisionQueue,
  DecisionQueueHeader,
  QueueEmpty,
  type DecisionQueueReason,
} from '@/features/shared/components/queue'
import { ErrorState, PageStack } from '@/features/shared'
import { PageLead } from '@/features/shared/components/page-lead'
import { useUrlFilter } from '@/hooks/use-url-param'
import { formatNumber } from '@/lib/app-locale'
import { Permission, usePermissions } from '@/lib/permissions'
import type { EASMSuggestionCard } from '@/lib/api/generated'
import { refreshEASMSuggestions, useEASMSuggestions } from '../hooks/use-easm-suggestions'
import { useEASMSummary } from '../hooks/use-easm-summary'
import { reviewReasonLabel } from '../lib/review-reasons'
import { AddressGroupsCard } from './easm-address-groups'
import {
  ConfirmedAddAll,
  ConfirmedAssetsTable,
  EASM_SUGGESTIONS_HREF,
  openNetworkQuestions,
} from './easm-decide-panel'
import { EASMReviewQueue } from './easm-review-queue'
import { EASMRuleSuggestions } from './easm-rule-suggestions'

/** The entries this page defines; any other `?reason=` is a queueing rule. */
const OWN_IDS = ['addresses', 'rules', 'confirmed', 'waiting', 'rejected'] as const

export function reviewHref(id: string): string {
  return `${EASM_SUGGESTIONS_HREF}?reason=${encodeURIComponent(id)}`
}

/** The reason the address asks for, old links included. */
export function selectedReviewReason(params: {
  reason: string
  tab: string
  all: string
}): string | undefined {
  if (params.reason) return params.reason
  if (params.tab === 'rejected') return 'rejected'
  if (params.tab === 'review' || params.all === '1') return 'waiting'
  return undefined
}

export function ReviewWorkspace() {
  const { t } = useTranslation()
  const { can } = usePermissions()
  const [reason] = useUrlFilter('reason', '')
  const [tab] = useUrlFilter('tab', '')
  const [all] = useUrlFilter('all', '0')
  const selectedId = selectedReviewReason({ reason, tab, all })

  const { cards, error, isLoading, mutate } = useEASMSuggestions()
  const { summary } = useEASMSummary()
  const loaded = !!cards && !isLoading
  const list = useMemo(() => cards?.cards ?? [], [cards])
  const addresses = list.find((c) => c.kind === 'addresses_behind_names')
  const confirmed = list.find((c) => c.kind === 'confirmed_out_of_scope')
  const networks = openNetworkQuestions(list)
  const byRule = summary?.attribution?.review_by_reason

  const reasons = useMemo<DecisionQueueReason[]>(() => {
    const unitDecisions = (n: number) =>
      `${formatNumber(n)} ${t('attackSurface.review.unit.decisions', '{count, plural, one {decision} other {decisions}}', { count: n })}`
    const unitNames = (n: number) =>
      `${formatNumber(n)} ${t('attackSurface.review.unit.names', '{count, plural, one {name} other {names}}', { count: n })}`
    const counted = (n: number | undefined, label: (n: number) => string) => ({
      count: n,
      countLabel: n === undefined ? undefined : label(n),
    })
    const addressCount = loaded ? (addresses?.count ?? 0) + networks : undefined
    const out: DecisionQueueReason[] = [
      {
        id: 'addresses',
        label: t('attackSurface.review.reason.addresses', 'Addresses behind your names'),
        why: t(
          'attackSurface.review.why.addresses',
          'Addresses your in-scope names resolve to, and networks to confirm as yours.'
        ),
        icon: Network,
        href: reviewHref('addresses'),
        ...counted(addressCount, unitDecisions),
      },
      {
        id: 'rules',
        label: t('attackSurface.review.reason.rules', 'Names outside every entry'),
        why: t(
          'attackSurface.review.why.rules',
          'Names found under no scope entry, grouped into rules you accept or reject at once.'
        ),
        icon: Tags,
        href: reviewHref('rules'),
        ...counted(loaded ? (cards?.name_rules ?? 0) : undefined, unitDecisions),
      },
      {
        id: 'confirmed',
        label: t('attackSurface.review.reason.confirmed', 'Confirmed, not in scope'),
        why: t(
          'attackSurface.review.why.confirmed',
          'Assets confirmed as yours that no scope entry covers, so scans skip them.'
        ),
        icon: Globe,
        href: reviewHref('confirmed'),
        ...counted(loaded ? (confirmed?.count ?? 0) : undefined, unitNames),
      },
    ]
    // The waiting names by the rule that queued them (only rules with names,
    // plus the one in the address).
    const rules = Object.entries(byRule ?? {}).filter(([, n]) => n > 0)
    if (
      selectedId &&
      !(OWN_IDS as readonly string[]).includes(selectedId) &&
      !rules.some(([r]) => r === selectedId)
    ) {
      rules.push([selectedId, 0])
    }
    for (const [rule, n] of rules) {
      out.push({
        id: rule,
        label: reviewReasonLabel(t, rule),
        why: t('attackSurface.review.why.rule', 'Waiting names this rule put in the queue.'),
        icon: ListChecks,
        href: reviewHref(rule),
        ...counted(summary ? n : undefined, unitNames),
      })
    }
    const waiting = summary
      ? (summary.attribution?.needs_review ?? 0) + (summary.attribution?.candidate ?? 0)
      : undefined
    out.push(
      {
        id: 'waiting',
        kind: 'view',
        label: t('attackSurface.review.reason.waiting', 'All waiting names'),
        why: t('attackSurface.review.why.waiting', 'Every name that waits for a decision.'),
        icon: Inbox,
        href: reviewHref('waiting'),
        ...counted(waiting, unitNames),
      },
      {
        id: 'rejected',
        kind: 'view',
        label: t('attackSurface.review.reason.rejected', 'Not ours'),
        why: t(
          'attackSurface.review.why.rejected',
          'Names marked not yours. Decide one again to undo.'
        ),
        icon: Ban,
        href: reviewHref('rejected'),
        ...counted(summary?.attribution?.rejected, unitNames),
      }
    )
    return out
  }, [t, loaded, addresses, confirmed, networks, cards, byRule, summary, selectedId])

  const withWork = loaded
    ? reasons.filter((r) => (r.kind ?? 'work') === 'work' && (r.count ?? 0) > 0).length
    : undefined

  // No name or address was found yet: nothing was decided either.
  const a = summary?.attribution
  const nothingYet =
    withWork === 0 &&
    !!a &&
    !summary?.surface?.total &&
    [
      a.confirmed,
      a.legacy,
      a.discovered,
      a.needs_review,
      a.candidate,
      a.dependency,
      a.monitor_only,
      a.rejected,
    ].every((n) => !n)

  const lead =
    withWork === 0 && !nothingYet ? (
      <PageLead
        state={t('attackSurface.review.summaryNone', 'Nothing waits for a decision')}
        help={t(
          'attackSurface.suggestions.description',
          'Names and addresses that need a person to decide whether they are yours. Nothing joins your scope until someone confirms it.'
        )}
      />
    ) : (
      <PageLead
        title={t('attackSurface.lead.review', 'Is this yours?')}
        // The tab counts names; this counts reasons, so it says so in words.
        state={
          withWork === undefined || nothingYet || error
            ? undefined
            : t(
                'attackSurface.review.summary',
                '{count, plural, one {1 reason needs a decision} other {# reasons need a decision}}',
                { count: withWork }
              )
        }
        help={t(
          'attackSurface.suggestions.description',
          'Names and addresses that need a person to decide whether they are yours. Nothing joins your scope until someone confirms it.'
        )}
      />
    )

  if (error) {
    return (
      <PageStack>
        {lead}
        <ErrorState
          title={t('attackSurface.decide.errorTitle', 'the suggestions')}
          error={error}
          onRetry={() => void mutate()}
        />
      </PageStack>
    )
  }

  return (
    <PageStack>
      {lead}
      <DecisionQueue
        data-testid="review-queue"
        listLabel={t('attackSurface.review.reasons', 'Decisions')}
        reasons={reasons}
        selectedId={selectedId}
        backHref={EASM_SUGGESTIONS_HREF}
        backLabel={t('attackSurface.review.back', 'Review')}
        firstRun={
          nothingYet
            ? {
                title: t(
                  'attackSurface.review.nothingFound',
                  'No names or addresses to decide yet'
                ),
                hint: t(
                  'attackSurface.review.nothingFoundHint',
                  'What is found from your domains and networks is listed here.'
                ),
                action: can(Permission.ScopeRead) ? (
                  <Button asChild variant="outline">
                    <Link href="/scope">
                      {t('attackSurface.review.openScope', 'Open the scope')}
                    </Link>
                  </Button>
                ) : undefined,
              }
            : undefined
        }
      >
        {(r) => (
          <ReviewPane
            key={r.id}
            id={r.id}
            addresses={addresses}
            confirmed={confirmed}
            canAdd={!!cards?.can_add && can(Permission.ScopeWrite)}
            canAnswerNetworks={cards?.can_answer_networks !== false}
          />
        )}
      </DecisionQueue>
    </PageStack>
  )
}

function ReviewPane({
  id,
  addresses,
  confirmed,
  canAdd,
  canAnswerNetworks,
}: {
  id: string
  addresses?: EASMSuggestionCard
  confirmed?: EASMSuggestionCard
  canAdd: boolean
  canAnswerNetworks: boolean
}) {
  const { t } = useTranslation()
  const nothing = (
    <QueueEmpty
      kind="nothing-waiting"
      title={t('attackSurface.decide.emptyTitle', 'Nothing to decide')}
      hint={t(
        'attackSurface.decide.emptyDescription',
        'Every address your names resolve to and every asset you confirmed is in scope, or nothing has been found yet.'
      )}
    />
  )
  if (id === 'addresses') {
    return (
      <>
        <DecisionQueueHeader />
        {addresses && ((addresses.count ?? 0) > 0 || (addresses.groups ?? []).length > 0) ? (
          <AddressGroupsCard
            card={addresses}
            canAdd={canAdd}
            canAnswerNetworks={canAnswerNetworks}
            embedded
          />
        ) : (
          nothing
        )}
      </>
    )
  }
  if (id === 'rules') {
    return (
      <>
        <DecisionQueueHeader />
        <EASMRuleSuggestions
          namesOnly
          embedded
          waitingHref={reviewHref('waiting')}
          onApplied={() => void refreshEASMSuggestions()}
        />
      </>
    )
  }
  if (id === 'confirmed') {
    return (
      <>
        <DecisionQueueHeader
          actions={canAdd && confirmed ? <ConfirmedAddAll card={confirmed} /> : undefined}
        />
        {confirmed && (confirmed.count ?? 0) > 0 ? (
          <ConfirmedAssetsTable card={confirmed} canAdd={canAdd} />
        ) : (
          nothing
        )}
      </>
    )
  }
  return (
    <NamesPane
      view={id === 'rejected' ? 'rejected' : 'review'}
      rule={id === 'waiting' || id === 'rejected' ? undefined : id}
    />
  )
}

/** A list of names (waiting, by rule, or Not ours) with its live total in the head. */
function NamesPane({ view, rule }: { view: 'review' | 'rejected'; rule?: string }) {
  const [total, setTotal] = useState<number | undefined>(undefined)
  const onTotal = useCallback((n: number | undefined) => setTotal(n), [])
  return (
    <>
      <DecisionQueueHeader count={total} />
      <EASMReviewQueue view={view} reason={rule} onTotal={onTotal} />
    </>
  )
}
