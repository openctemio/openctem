'use client'

/**
 * Refused CI pipelines (api RFC-051): the latest token exchanges no trust
 * configuration admitted, with the rules that refused them and how to fix
 * each, so whoever sets up a pipeline sees why it does not report.
 */

import { useMemo, useState } from 'react'
import { ArrowRight, CheckCircle2, ChevronRight, ShieldX } from 'lucide-react'
import Link from '@/components/link'
import { ErrorState, RelativeTime } from '@/features/shared'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { useTrustRefusals } from '../api/use-ci'
import { PROVIDER_LABEL, isKnownRefusal } from '../lib/ci'
import { refusalFixes, type FixRules, type RefusalFix } from '../lib/connect'
import {
  currentRefusal,
  groupRefusals,
  refusalStanding,
  splitByAge,
  splitRefusals,
  REFUSAL_GROUPS_PAGE,
  type RefusalGroup,
} from '../lib/refusal-groups'
import { signedRefusals } from '../lib/unverified-refusals'
import { useRefusedSince } from '../lib/use-refused-since'
import type { CITokenRefusal } from '../types'
import { EmptyState } from '@/features/shared/components/empty-state'

type TFn = ReturnType<typeof useTranslation>['t']

/** The translated reason and fix of a refusal code (the code itself when unknown). */
export function refusalText(code: string, t: TFn): { reason: string; fix: string } {
  if (!isKnownRefusal(code)) return { reason: code, fix: '' }
  return {
    reason: t(`scans.ci.refusal.${code}`, code),
    fix: t(`scans.ci.refusal.${code}Fix`, ''),
  }
}

/** The reasons of one refusal in plain words, one line each (they wrap on a phone). */
export function RefusalReasons({ reasons }: { reasons?: string[] }) {
  const { t } = useTranslation()
  return (
    <ul className="space-y-0.5" data-testid="ci-refusal-reasons">
      {(reasons ?? []).map((code) => (
        <li key={code} className="flex items-start gap-1.5 font-medium">
          <ShieldX className="mt-0.5 size-4 shrink-0 text-warning" aria-hidden />
          <span className="min-w-0 break-words">{refusalText(code, t).reason}</span>
        </li>
      ))}
    </ul>
  )
}

/** The button text of a one-click fix. */
export function fixLabel(fix: RefusalFix, t: TFn): string {
  switch (fix.kind) {
    case 'allowBranch':
      return fix.family
        ? t('scans.ci.fix.allowBranchFamily', 'Allow {value}', { value: fix.value })
        : t('scans.ci.fix.allowBranch', 'Allow branch {value}', { value: fix.value })
    case 'allowRepository':
      return t('scans.ci.fix.allowRepository', 'Allow project {value}', { value: fix.value })
    case 'addDefinition':
      return t('scans.ci.fix.addDefinition', 'Add this pipeline file')
    case 'openDefinitions':
      return t('scans.ci.fix.openDefinitions', 'Open pipeline files')
    case 'protectedBranch':
      return t('scans.ci.fix.protectedBranch', 'Change the branch rule')
    case 'approveProject':
      return t('scans.ci.fix.approveProject', 'Approve this project')
    case 'approveGroup':
      return t('scans.ci.fix.approveGroup', 'Approve its group {value}', { value: fix.value })
  }
}

/** What admits a refused job now: the rule's entry, else the configuration. */
export function allowedByText(r: CITokenRefusal, t: TFn): string {
  const value = r.now?.value || r.now?.config_name
  return value
    ? t('scans.ci.refusals.allowedBy', 'Now allowed by {value}', { value })
    : t('scans.ci.refusals.allowedByRules', 'Now allowed by the current rules')
}

/**
 * One refusal: where it came from, when, and why with the fix. With
 * `onFix`, each fix that changes a configuration is a button; the change is
 * shown in the configuration's editor and saved only from there. A job the
 * current rules admit says what admits it and offers no fix; one they still
 * refuse for another cause shows that cause.
 */
export function RefusalDetail({
  refusal: recorded,
  onFix,
  rules,
  count = 1,
  firstAt,
}: {
  refusal: CITokenRefusal
  onFix?: (fix: RefusalFix) => void
  /** The rules the fixes edit: a fix already in them is not offered. */
  rules?: FixRules
  /** How many identical jobs this refusal stands for (a group). */
  count?: number
  /** When the oldest job of the group was refused. */
  firstAt?: string
}) {
  const { t } = useTranslation()
  const standing = refusalStanding(recorded, rules)
  const allowed = standing === 'allowed' || standing === 'appliedSince'
  const refusal = currentRefusal(recorded)
  const fixButtons = onFix && !allowed ? refusalFixes(refusal, rules) : []
  const definition = fixButtons.find((f) => f.kind === 'addDefinition')
  const fixes = allowed
    ? []
    : (refusal.reasons ?? [])
        .map((code) => refusalText(code, t).fix)
        .filter((f): f is string => !!f)
  const showFirst = count > 1 && !!firstAt && firstAt !== refusal.at
  return (
    <div className="space-y-1 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="break-words font-medium">
          {refusal.repository || t('scans.ci.refusals.unknownRepository', 'Unknown repository')}
        </span>
        {refusal.provider && (
          <Badge variant="secondary">{PROVIDER_LABEL[refusal.provider] ?? refusal.provider}</Badge>
        )}
        {count > 1 && (
          <Badge variant="outline" data-testid="ci-refusal-count">
            {t('scans.ci.refusals.times', '{count} jobs', { count })}
          </Badge>
        )}
        {refusal.at && (
          <span className="text-muted-foreground">
            {showFirst && (
              <>
                {t('scans.ci.refusals.firstSeen', 'first')} <RelativeTime date={firstAt} />
                {', '}
              </>
            )}
            {count > 1 && `${t('scans.ci.refusals.lastSeen', 'last')} `}
            <RelativeTime date={refusal.at} />
          </span>
        )}
      </div>
      {(refusal.ref || refusal.event) && (
        <div className="break-words text-muted-foreground">
          {[refusal.event, refusal.ref].filter(Boolean).join(', ')}
        </div>
      )}
      {allowed ? (
        <p className="flex items-start gap-1.5 font-medium" data-testid="ci-refusal-allowed-by">
          <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-success" aria-hidden />
          <span className="min-w-0 break-words">
            {standing === 'appliedSince'
              ? t(
                  'scans.ci.refusals.appliedSince',
                  'The current rules allow this now; this record is from before the change.'
                )
              : allowedByText(recorded, t)}
          </span>
        </p>
      ) : (
        <RefusalReasons reasons={refusal.reasons} />
      )}
      {fixes.length > 0 && (
        <ul className="list-disc space-y-0.5 pl-5 text-muted-foreground">
          {fixes.map((f) => (
            <li key={f}>{f}</li>
          ))}
        </ul>
      )}
      {definition?.kind === 'addDefinition' && (
        <p
          className="break-words text-xs text-muted-foreground"
          data-testid="ci-refusal-definition"
        >
          {t('scans.ci.fix.tokenSays', 'The job names: {value}', { value: definition.value })}
        </p>
      )}
      {fixButtons.length > 0 && (
        <div className="flex flex-wrap gap-2 pt-1">
          {fixButtons.map((f) => (
            <Button
              key={`${f.kind}:${'value' in f ? f.value : ''}`}
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onFix?.(f)}
            >
              {fixLabel(f, t)}
            </Button>
          ))}
        </div>
      )}
    </div>
  )
}

/** One page of refusal groups with "Show more". */
function GroupRows({
  groups,
  onFix,
  canFix,
  rulesOf,
  page,
  testId,
}: {
  groups: RefusalGroup[]
  onFix?: (refusal: CITokenRefusal, fix: RefusalFix) => void
  canFix?: (refusal: CITokenRefusal) => boolean
  rulesOf?: (refusal: CITokenRefusal) => FixRules | undefined
  page: number
  testId?: string
}) {
  const { t } = useTranslation()
  const [limit, setLimit] = useState(page)
  const shown = groups.slice(0, limit)
  const rest = groups.length - shown.length
  return (
    <>
      <ul className="divide-y rounded-lg border" data-testid={testId}>
        {shown.map((g) => (
          <li key={g.key} className="p-3" data-testid="ci-refusal">
            <RefusalDetail
              refusal={g.refusal}
              count={g.count}
              firstAt={g.firstAt}
              rules={rulesOf?.(g.refusal)}
              onFix={
                onFix && (!canFix || canFix(g.refusal)) ? (f) => onFix(g.refusal, f) : undefined
              }
            />
          </li>
        ))}
      </ul>
      {(rest > 0 || limit > page) && (
        <div className="flex justify-end">
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setLimit((l) => (rest > 0 ? l + page : page))}
          >
            {rest > 0
              ? t('scans.ci.refusals.showMore', 'Show {count} more', {
                  count: Math.min(rest, page),
                })
              : t('scans.ci.refusals.showFewer', 'Show fewer')}
          </Button>
        </div>
      )}
    </>
  )
}

/** A collapsed section of refusal groups under a title, with one line saying what they are. */
function RefusalSection({
  title,
  description,
  groups,
  rulesOf,
  page,
  testId,
}: {
  title: string
  description: string
  groups: RefusalGroup[]
  rulesOf?: (refusal: CITokenRefusal) => FixRules | undefined
  page: number
  testId: string
}) {
  if (groups.length === 0) return null
  return (
    <Collapsible data-testid={testId}>
      <CollapsibleTrigger className="group flex items-center gap-1.5 rounded-sm text-sm font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring">
        <ChevronRight
          className="size-4 shrink-0 transition-transform group-data-[state=open]:rotate-90"
          aria-hidden
        />
        {title}
      </CollapsibleTrigger>
      <CollapsibleContent className="space-y-2 pt-2">
        <p className="text-sm text-muted-foreground">{description}</p>
        <GroupRows groups={groups} rulesOf={rulesOf} page={page} testId={`${testId}-list`} />
      </CollapsibleContent>
    </Collapsible>
  )
}

/**
 * Refused jobs, identical ones (same repository, ref, rule and fix) folded
 * into one row with their count and when the first and last came. Only jobs
 * the current rules still refuse, refused in the last REFUSAL_NOTICE_DAYS,
 * stay in the open list (the same window as the health headline); the rest
 * fold into sections: older ones, those that cannot be judged again, and
 * those the current rules admit (or whose causes were applied since). The
 * first `page` groups show; "Show more" adds a page at a time.
 */
export function RefusalGroupList({
  refusals,
  onFix,
  canFix,
  rulesOf,
  page = REFUSAL_GROUPS_PAGE,
  testId,
}: {
  refusals: CITokenRefusal[]
  onFix?: (refusal: CITokenRefusal, fix: RefusalFix) => void
  /** Whether a configuration exists for the fix to edit (all, when left out). */
  canFix?: (refusal: CITokenRefusal) => boolean
  /** The rules a refusal's fix edits: fixes already in them are not offered. */
  rulesOf?: (refusal: CITokenRefusal) => FixRules | undefined
  page?: number
  testId?: string
}) {
  const { t } = useTranslation()
  // The clock is read once per mount; a render must not change the answer.
  const [now] = useState(() => Date.now())
  const { recent, older, allowed, unknown } = useMemo(() => {
    const split = splitRefusals(refusals, rulesOf)
    const byAge = splitByAge(groupRefusals(split.refused), now, REFUSAL_NOTICE_DAYS)
    return {
      recent: byAge.recent,
      older: byAge.older,
      allowed: groupRefusals(split.allowed),
      unknown: groupRefusals(split.unknown),
    }
  }, [refusals, rulesOf, now])
  return (
    <div className="space-y-2">
      {recent.length > 0 ? (
        <GroupRows
          groups={recent}
          onFix={onFix}
          canFix={canFix}
          rulesOf={rulesOf}
          page={page}
          testId={testId}
        />
      ) : (
        <p className="text-sm text-muted-foreground" data-testid={testId}>
          {older.length > 0
            ? t(
                'scans.ci.refusals.noneStillRecent',
                'No job still refused by the current rules in the last {days, plural, one {# day} other {# days}}.',
                { days: REFUSAL_NOTICE_DAYS }
              )
            : t(
                'scans.ci.refusals.noneStill',
                'No refused job is still refused by the current rules.'
              )}
        </p>
      )}
      <RefusalSection
        title={t('scans.ci.refusals.olderTitle', 'Older ({count})', { count: older.length })}
        description={t(
          'scans.ci.refusals.olderDescription',
          'Still refused by the current rules, but the last job came more than {days, plural, one {# day} other {# days}} ago. The pipeline may have stopped running on this branch.',
          { days: REFUSAL_NOTICE_DAYS }
        )}
        groups={older}
        rulesOf={rulesOf}
        page={page}
        testId="ci-refusals-older"
      />
      <RefusalSection
        title={t('scans.ci.refusals.unknownTitle', 'Cannot be checked again ({count})', {
          count: unknown.length,
        })}
        description={t(
          'scans.ci.refusals.unknownDescription',
          'An older version refused these jobs and did not record everything the rules read now (such as whether the branch is protected), so the current rules cannot check them again. The next run of each pipeline is judged as usual.'
        )}
        groups={unknown}
        rulesOf={rulesOf}
        page={page}
        testId="ci-refusals-unknown"
      />
      <RefusalSection
        title={t('scans.ci.refusals.allowedTitle', 'Allowed by the current rules ({count})', {
          count: allowed.length,
        })}
        description={t(
          'scans.ci.refusals.allowedDescription',
          'These jobs were refused before the rules changed. The rules as they are now would let them in; the next run is judged again.'
        )}
        groups={allowed}
        rulesOf={rulesOf}
        page={page}
        testId="ci-refusals-allowed"
      />
    </div>
  )
}

/** How many refusal groups the Trusted pipelines section shows before "Show more". */
export const REFUSALS_SHOWN = 3

/** The heading id of the refused pipelines block, the target of the Pipelines tab's notice. */
export const REFUSALS_ID = 'ci-setup-refused'

/** The window the Pipelines tab's notice counts refusals over. */
export const REFUSAL_NOTICE_DAYS = 7

/**
 * Refusals at or after `now - days` that the current rules still refuse
 * (one they admit now, whose causes were applied since, or that cannot be
 * judged again is not counted). `rules`: the rules the fixes edit.
 */
export function recentRefusals(
  list: CITokenRefusal[],
  now: number,
  days = REFUSAL_NOTICE_DAYS,
  rules?: FixRules
): CITokenRefusal[] {
  const since = now - days * 86_400_000
  return list.filter(
    (r) => refusalStanding(r, rules) === 'refused' && !!r.at && Date.parse(r.at) >= since
  )
}

/**
 * One line above the pipelines for a CI writer: pipelines were refused
 * lately, and where to see why. A refused pipeline never appears in the
 * list, so without this line a wrong trust rule looks like silence.
 */
export function CIRefusalNotice({ canWrite }: { canWrite: boolean }) {
  const { t } = useTranslation()
  // One read: every load of the page pays it.
  const { data, error, mutate } = useTrustRefusals({ enabled: canWrite })
  const unverified = data?.unverified
  const sinceText = useRefusedSince()
  // The clock is read once per mount; a render must not change the answer.
  const [now] = useState(() => Date.now())
  if (!canWrite) return null
  const n = recentRefusals(data?.data ?? [], now).length
  const signed = sinceText(
    signedRefusals(unverified?.data ?? [], unverified?.configured_issuers ?? [], now).now
  )
  const link =
    'inline-flex items-center gap-1 rounded-sm font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring'
  // Refused jobs that are already known stay; a failed read does not hide them.
  if (error && n === 0 && !signed)
    return (
      <p
        className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm"
        data-testid="ci-refusal-notice"
      >
        <ShieldX className="size-4 shrink-0 text-warning" aria-hidden />
        <span>{t('scans.ci.status.unchecked', 'Refused jobs could not be checked.')}</span>
        <button type="button" onClick={() => void mutate()} className={link}>
          {t('common.retry', 'Retry')}
        </button>
      </p>
    )
  if (n === 0 && !signed) return null
  return (
    <p
      className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm"
      data-testid="ci-refusal-notice"
    >
      <ShieldX className="size-4 shrink-0 text-warning" aria-hidden />
      {signed && <span>{signed}.</span>}
      {n > 0 && (
        <span>
          {t(
            n === 1 ? 'scans.ci.refusals.notice.one' : 'scans.ci.refusals.notice.other',
            n === 1
              ? '1 pipeline was refused in the last {days} days.'
              : '{count} pipelines were refused in the last {days} days.',
            { count: n, days: REFUSAL_NOTICE_DAYS }
          )}
        </span>
      )}
      <Link href="/ci-cd?tab=connections&refused=1" className={link}>
        {t('scans.ci.refusals.noticeLink', 'See why')}
        <ArrowRight className="size-3.5" aria-hidden />
      </Link>
    </p>
  )
}

/**
 * Recent refused pipelines under Trusted pipelines (CI write only): the
 * latest few, newest first, each with why and how to fix it.
 */
export function CITrustRefusals({
  canWrite,
  onFix,
  canFix,
  rulesOf,
  bare = false,
}: {
  canWrite: boolean
  /** Without its heading (inside a sheet that names it). */
  bare?: boolean
  /** Open the configuration a refusal's fix edits. */
  onFix?: (refusal: CITokenRefusal, fix: RefusalFix) => void
  /** Whether a configuration exists for the fix to edit. */
  canFix?: (refusal: CITokenRefusal) => boolean
  /** The rules a refusal's fix edits. */
  rulesOf?: (refusal: CITokenRefusal) => FixRules | undefined
}) {
  const { t } = useTranslation()
  const { data, error, isLoading, mutate } = useTrustRefusals({ enabled: canWrite })
  if (!canWrite) return null
  const list = data?.data ?? []
  return (
    <section aria-labelledby={REFUSALS_ID} className="space-y-2" data-testid="ci-refusals">
      <div className={bare ? 'sr-only' : undefined}>
        <h3 id={REFUSALS_ID} className="flex items-center gap-2 text-sm font-medium">
          <ShieldX className="size-4 text-muted-foreground" aria-hidden />
          {t('scans.ci.refusals.title', 'Recent refused pipelines')}
        </h3>
        <p className="text-sm text-muted-foreground">
          {t(
            'scans.ci.refusals.description',
            'Pipelines whose identity no trust configuration admitted, with the rule that refused each one.'
          )}
        </p>
      </div>
      {error ? (
        <ErrorState
          title={t('scans.ci.refusals.title', 'Recent refused pipelines')}
          error={error}
          onRetry={() => mutate()}
        />
      ) : isLoading ? (
        <Skeleton className="h-16 w-full" />
      ) : list.length === 0 ? (
        <EmptyState
          card={false}
          title={t('scans.ci.refusals.none', 'No pipeline has been refused recently')}
        />
      ) : (
        <RefusalGroupList
          refusals={list}
          onFix={onFix}
          canFix={canFix ?? (() => false)}
          rulesOf={rulesOf}
          page={bare ? REFUSAL_GROUPS_PAGE : REFUSALS_SHOWN}
        />
      )}
    </section>
  )
}
