'use client'

/**
 * The finding's properties (who, when and where) as a
 * label → value list in the page's right rail (and in the drawer). Status,
 * severity and assignee are editable in place through `useFindingTriage`.
 *
 * Read top to bottom: state (status, severity, priority, assignee, SLA), then
 * where (asset, source), then when (first / last seen), then trivia.
 */

import { SlaWhyThisDate } from './sla-why-this-date'
import { assigneeLabel } from '../../lib/assignee-label'
import { VERSION_MATCH_TOOL } from '@/features/vuln-matching/types'
import { findingStatusesInCategory } from '@/features/findings/types/finding.types'
import Link from '@/components/link'
import { useTranslation } from '@/context/i18n-provider'
import { ArrowUpRight } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import {
  PropertyFold,
  PropertyGroup,
  PropertyList,
  PropertyRow,
  IdValue,
} from '@/features/shared/components/detail'
import { maskedFindingLocation } from '@/features/findings/lib/finding-location'
import { RelativeTime } from '@/features/shared/components/relative-time'
import { isBreach, slaCountdown, slaCountdownText } from '@/features/sla/lib/sla'
import { useNow } from '@/hooks/use-now'
import { useOrgTimeZone } from '@/features/sla/lib/org-time-zone'
import { cn } from '@/lib/utils'
import type { FindingDetail } from '../../types'
import type { FindingTriage } from '../../hooks/use-finding-triage'
import { StatusSelect } from '../status-select'
import { FindingTurnLine } from '../finding-turn'
import { isFindingTurn } from '../../lib/finding-turn'
import { FindingTicketLinks } from './finding-ticket-links'
import { SeveritySelect } from '../severity-select'
import { SeverityProvenance } from './severity-provenance'
import { useCanMutate } from '@/lib/permissions'
import { TriageLockedNote } from '../triage-locked-note'
import { AssigneeSelect } from '../assignee-select'
import { FindingPeople } from './finding-people'
import { FindingWhoDid, StepActor } from './finding-who-did'
import { FindingLastChange } from '../finding-last-change'
import { useUrlFilter } from '@/hooks/use-url-param'
import { PriorityClassBadge } from '../priority-class-badge'
import { findingAssetTypeLabel } from '../../lib/finding-asset-type'
import { userTags } from '../../lib/finding-display'
import { assetDetailHref, isLinkableAssetId } from '../../lib/asset-link'
import { findingDetailHref } from '../../lib/finding-link'
import { findingSourceText, isTriageLocked } from '../../lib/finding-detail'
import { closureReasonLabel, verificationLabel } from '../../lib/closure'
import { CRITICALITY_LABEL_KEYS, CRITICALITY_LABELS } from '@/lib/criticality'
import { formatDate as localeFormatDate } from '@/lib/app-locale'

const CLOSED = new Set<string>(findingStatusesInCategory('closed'))

function formatDate(iso: string | undefined, _locale: string, timeZone?: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (isNaN(d.getTime())) return ''
  return localeFormatDate(d, { month: 'short', day: 'numeric', year: 'numeric', timeZone })
}

/** The date, and under it the time left or past due in the words of the findings list. */
export function SlaDue({
  deadline,
  status,
  closed,
  kevCapped,
}: {
  deadline?: string
  status?: string
  closed?: boolean
  /** The SLA policy's known exploited (KEV) cap shortened the deadline. */
  kevCapped?: boolean
}) {
  const { t, locale } = useTranslation()
  const timeZone = useOrgTimeZone()
  const now = useNow(60_000)
  if (!deadline)
    return <span className="text-muted-foreground">{t('findings.properties.noSla', 'No SLA')}</span>
  const c = slaCountdown(deadline, now, timeZone)
  const late = c?.overdue === true
  return (
    <span>
      <span className="tabular-nums">{formatDate(deadline, locale, timeZone)}</span>
      {c && !closed && (
        <span
          className={cn(
            'block text-xs tabular-nums',
            late || isBreach(status) ? 'font-medium text-destructive' : 'text-muted-foreground',
            !late && status === 'warning' && 'text-warning'
          )}
        >
          {slaCountdownText(c, t)}
        </span>
      )}
      {kevCapped && (
        <span data-slot="sla-kev-capped" className="block text-xs text-muted-foreground">
          {t('findings.properties.slaKevCapped', 'Shortened because it is in CISA KEV')}
        </span>
      )}
    </span>
  )
}

/**
 * A closed finding's state row, in place of the SLA countdown: the words of
 * its closed status and the day it was closed. An accepted risk says until
 * when (the day the finding reopens); a duplicate links the finding it
 * duplicates.
 */
export function ClosedStateRow({ finding, status }: { finding: FindingDetail; status: string }) {
  const { t, locale } = useTranslation()
  const closedOn = formatDate(finding.resolvedAt, locale)
  const on = closedOn ? (
    <span className="block text-xs text-muted-foreground tabular-nums">
      {t('findings.properties.closedOn', 'On {date}', { date: closedOn })}
    </span>
  ) : null
  // What the person who closed it wrote: the reason a reader looks for first.
  const note = finding.closeNote ? (
    <span
      className="mt-0.5 line-clamp-3 block text-xs break-words text-muted-foreground"
      title={finding.closeNote}
      data-slot="finding-close-note"
    >
      {finding.closeNote}
    </span>
  ) : null

  // Who closed it, as the server says; without that, only what the finding
  // itself says of a machine.
  const closedBy = finding.steps?.closed?.by
  const fixedBy = finding.steps?.fix_reported?.by
  const sameAsFix = closedBy?.kind === 'person' && !!closedBy.id && closedBy.id === fixedBy?.id
  const who = closedBy ? (
    <span className="block text-xs text-muted-foreground" data-slot="finding-closed-by">
      <StepActor actor={closedBy} />
      {sameAsFix && (
        <span className="block">
          {t('findings.whoDid.sameAsFix', 'Same person who reported the fix')}
        </span>
      )}
    </span>
  ) : null
  if (status === 'accepted') {
    const until = formatDate(finding.acceptanceExpiresAt, locale)
    return (
      <PropertyRow label={t('findings.properties.riskAccepted', 'Risk accepted')}>
        <span data-slot="finding-closed-state">
          {until ? (
            <span className="tabular-nums">
              {t('findings.properties.acceptedUntil', 'Until {date}', { date: until })}
            </span>
          ) : (
            <span className="text-muted-foreground">
              {t('findings.properties.acceptedNoEnd', 'No end date')}
            </span>
          )}
          {on}
          {who}
          {note}
        </span>
      </PropertyRow>
    )
  }
  if (status === 'duplicate') {
    return (
      <PropertyRow label={t('findings.properties.duplicateOf', 'Duplicate of')}>
        <span data-slot="finding-closed-state">
          {finding.duplicateOf ? (
            <Link
              href={findingDetailHref(finding.duplicateOf)}
              className="rounded-sm font-medium hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
            >
              {t('findings.properties.originalFinding', 'The original finding')}
              <ArrowUpRight className="ms-0.5 inline h-3.5 w-3.5 align-text-top" aria-hidden />
            </Link>
          ) : (
            <span className="text-muted-foreground">
              {t('findings.properties.originalUnknown', 'Original not recorded')}
            </span>
          )}
          {on}
          {who}
        </span>
      </PropertyRow>
    )
  }
  // Why a machine closed it, only where the way it was proven says so. A
  // retest resolve carries the person who asked for the retest.
  const automatic =
    status !== 'resolved'
      ? null
      : finding.verification === 'retest'
        ? t('findings.properties.closedByRetest', 'Automatic, because the retest passed')
        : finding.verification === 'covered_scan' && !finding.resolvedBy
          ? t('findings.properties.closedByScan', 'Automatic, because a scan no longer found it')
          : null
  const label =
    status === 'false_positive'
      ? t('findings.properties.markedFalsePositive', 'Marked false positive')
      : status === 'resolved'
        ? t('findings.properties.resolved', 'Resolved')
        : t('findings.properties.closed', 'Closed')
  return (
    <PropertyRow label={label}>
      <span data-slot="finding-closed-state">
        <span className="tabular-nums">
          {closedOn || <span className="text-muted-foreground">-</span>}
        </span>
        {who}
        {!who && automatic && (
          <span className="block text-xs break-words text-muted-foreground">{automatic}</span>
        )}
        {note}
      </span>
    </PropertyRow>
  )
}

export interface FindingPropertiesProps {
  finding: FindingDetail
  triage: FindingTriage
  /** Hide the edit controls (e.g. pentest findings are managed in the campaign). */
  readOnly?: boolean
  /**
   * The drawer: leave out status, severity and assignee (edited in its header
   * row), the priority (the "Why it matters" card leads with it) and the ID
   * (in its menu).
   */
  hideTriage?: boolean
  className?: string
}

export function FindingProperties({
  finding,
  triage,
  readOnly,
  hideTriage,
  className,
}: FindingPropertiesProps) {
  const { t, locale } = useTranslation()
  const locked = isTriageLocked(finding.source, readOnly)
  // Re-scoring needs findings:severity, which a remediation owner may lack.
  const canRescore = useCanMutate('PATCH /api/v1/findings/{id}/severity')
  const canAssign = useCanMutate('POST /api/v1/findings/{id}/assign')
  // The activity panel of the finding page (`?activity=open`).
  const [, setActivity] = useUrlFilter('activity', '')
  const asset = finding.assets[0]
  const crit = asset?.criticality
  // Where on the asset: the port, URL path or file:line (masked like the list).
  const assetPlace = asset
    ? maskedFindingLocation({
        asset: { name: asset.name },
        file_path: finding.filePath,
        start_line: finding.startLine,
        network_port: finding.scannerFacts?.networkPort,
        network_transport: finding.scannerFacts?.networkTransport,
      })
    : null
  // Type, criticality and exposure as separate muted pieces (no middot join).
  const assetCaptionParts: string[] = asset
    ? [
        findingAssetTypeLabel(asset.type, t),
        crit === 'critical'
          ? t('findings.properties.criticalAsset', 'Critical asset')
          : crit === 'none'
            ? t('findings.properties.critNotRated', 'Criticality not rated')
            : crit
              ? t('findings.properties.critLevel', '{level} criticality', {
                  level: t(CRITICALITY_LABEL_KEYS[crit], CRITICALITY_LABELS[crit]),
                })
              : null,
        asset.exposure && asset.exposure !== 'unknown'
          ? t(
              `assets.exposure.${asset.exposure}`,
              asset.exposure.charAt(0).toUpperCase() + asset.exposure.slice(1)
            )
          : null,
      ].filter((part): part is string => Boolean(part))
    : []
  const closed = CLOSED.has(triage.status)
  // A campaign's finding has no last change to show: its history is the campaign's.
  const showLastChange = finding.source !== 'pentest'
  // A line of words under the status: whose turn it is, or why it is locked.
  const statusHasNote = locked || isFindingTurn(finding.turn)
  // People's labels only; scanner artefacts (tool, file, type) are noise here.
  const tags = userTags(finding)
  // A version-based match has no scanning tool behind it (RFC-066).
  const tool =
    finding.toolName === VERSION_MATCH_TOOL
      ? t('findings.properties.versionMatch', 'Version match')
      : [finding.toolName, finding.toolVersion].filter(Boolean).join(' ')

  const assigneeNode = hideTriage ? (
    <span className={triage.assignee ? undefined : 'text-muted-foreground'}>
      {assigneeLabel(triage.assignee, {
        assigned: t('findings.assigneeSelect.assigned', 'Assigned'),
        unassigned: t('findings.properties.unassigned', 'Unassigned'),
      })}
    </span>
  ) : (
    <AssigneeSelect
      findingId={finding.id}
      disabled={locked || !canAssign}
      value={
        triage.assignee
          ? {
              id: triage.assignee.id,
              name: triage.assignee.name,
              email: triage.assignee.email,
              role: triage.assignee.role,
            }
          : null
      }
      onChange={(u) =>
        triage.changeAssignee(
          u ? { id: u.id, name: u.name, email: u.email || '', role: 'analyst' } : null
        )
      }
      loading={triage.assigneeBusy}
      variant="ghost"
      showFullName
      placeholder={t('findings.properties.unassigned', 'Unassigned')}
    />
  )

  return (
    <PropertyList label={t('findings.properties.ariaLabel', 'Properties')} className={className}>
      <PropertyGroup>
        {!hideTriage && (
          <>
            <PropertyRow
              label={t('findings.properties.status', 'Status')}
              top={statusHasNote}
              // The note keeps as far from the severity control as the SLA lines from their rule.
              className={cn(statusHasNote && 'md:pb-2')}
            >
              <StatusSelect
                findingId={finding.id}
                value={triage.status}
                subStatusId={triage.subStatusId}
                allowSubStatusMoves
                onChange={triage.changeStatus}
                loading={triage.statusBusy}
                disabled={locked}
              />
              {/* After a status change the turn is the old one until the finding is read again. */}
              {triage.status === finding.status && (
                <FindingTurnLine
                  turn={finding.turn}
                  reviewer={finding.reviewer}
                  className="mt-0.5"
                />
              )}
              {/* A locked control says why, once (status, severity and assignee). */}
              {locked && <TriageLockedNote className="mt-0.5 block" />}
            </PropertyRow>
            <PropertyRow label={t('findings.properties.severity', 'Severity')}>
              <SeveritySelect
                value={triage.severity}
                onChange={triage.changeSeverity}
                loading={triage.severityBusy}
                disabled={locked || !canRescore || !!finding.pendingSeverityRequest}
                cvss={finding.cvssOwn}
                showIcon={false}
              />
              <SeverityProvenance
                finding={finding}
                canRescore={!locked && canRescore}
                onRestore={triage.restoreSeverity}
              />
            </PropertyRow>
          </>
        )}
        {!hideTriage && (
          <PropertyRow label={t('findings.properties.priority', 'Priority')}>
            {finding.priorityClass ? (
              <span className="inline-flex items-center gap-1.5">
                <PriorityClassBadge priorityClass={finding.priorityClass} showWord />
                {finding.priorityClassOverride && (
                  <span className="text-xs text-muted-foreground">
                    {t('findings.properties.setManually', 'set manually')}
                  </span>
                )}
              </span>
            ) : (
              <span className="text-muted-foreground">
                {t('findings.properties.notClassified', 'Not classified')}
              </span>
            )}
          </PropertyRow>
        )}
        {closed ? (
          <ClosedStateRow finding={finding} status={triage.status} />
        ) : (
          <PropertyRow
            label={t('findings.properties.slaDue', 'SLA due')}
            top={!!finding.slaDeadline}
          >
            <div className="flex flex-col items-start gap-0.5 max-md:items-end max-md:group-data-under/row:items-start">
              <SlaDue
                deadline={finding.slaDeadline}
                status={finding.slaStatus}
                kevCapped={finding.slaKevCapped}
              />
              <SlaWhyThisDate
                basis={finding.slaBasis}
                priorityClass={finding.priorityClass}
                severity={finding.severity}
              />
            </div>
          </PropertyRow>
        )}
      </PropertyGroup>
      <FindingPeople
        findingId={finding.id}
        assignee={assigneeNode}
        showReviewer={finding.source !== 'pentest'}
        reviewer={finding.reviewer}
      />
      <FindingWhoDid triage={finding.triage} steps={finding.steps} historyLink={!hideTriage} />

      {(showLastChange || finding.lastSeenAt) && (
        <PropertyGroup>
          {showLastChange && (
            <PropertyRow label={t('findings.properties.lastChange', 'Last change')} top>
              <FindingLastChange
                size="full"
                change={finding.lastChange}
                onOpen={hideTriage ? undefined : () => setActivity('open')}
              />
            </PropertyRow>
          )}
          {finding.lastSeenAt && (
            <PropertyRow label={t('findings.properties.lastSeen', 'Last seen')}>
              <RelativeTime date={finding.lastSeenAt} past />
            </PropertyRow>
          )}
        </PropertyGroup>
      )}

      {/* Phone: the state rows stay visible, the rest is one tap away. */}
      <PropertyFold
        label={t('findings.properties.moreDetails', 'Asset, dates and more')}
        openLabel={t('findings.properties.fewerDetails', 'Fewer details')}
      >
        <PropertyGroup>
          {asset && (
            <PropertyRow label={t('findings.properties.asset', 'Asset')}>
              <span className="block min-w-0">
                {isLinkableAssetId(asset.id) ? (
                  <Link
                    href={assetDetailHref(asset.id)}
                    className="rounded-sm font-medium break-words hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
                  >
                    {asset.name}
                    <ArrowUpRight
                      className="ms-0.5 inline h-3.5 w-3.5 align-text-top"
                      aria-hidden
                    />
                  </Link>
                ) : (
                  <span className="font-medium">{asset.name}</span>
                )}
                {assetPlace?.detail && (
                  <span
                    data-slot="asset-place"
                    className="block font-mono text-xs break-all"
                    title={assetPlace.full}
                  >
                    {/^[:/]/.test(assetPlace.detail) ? assetPlace.full : assetPlace.detail}
                  </span>
                )}
                {assetCaptionParts.length > 0 && (
                  <span
                    data-slot="asset-caption"
                    className="flex flex-wrap gap-x-2 text-xs text-muted-foreground"
                  >
                    {assetCaptionParts.map((part) => (
                      <span key={part}>{part}</span>
                    ))}
                  </span>
                )}
                {finding.assets.length > 1 && (
                  <span className="block text-xs text-muted-foreground">
                    {t('findings.properties.moreAssets', '+{count} more', {
                      count: finding.assets.length - 1,
                    })}
                  </span>
                )}
              </span>
            </PropertyRow>
          )}
          <PropertyRow label={t('findings.properties.foundBy', 'Found by')}>
            <span>
              {findingSourceText(t, finding.source)}
              {tool && <span className="block text-xs text-muted-foreground">{tool}</span>}
            </span>
          </PropertyRow>
          <PropertyRow label={t('findings.properties.firstSeen', 'First seen')}>
            <span title={finding.discoveredAt}>
              <span className="tabular-nums">{formatDate(finding.discoveredAt, locale)}</span>
              <span className="block text-xs text-muted-foreground">
                <RelativeTime date={finding.discoveredAt} />
              </span>
            </span>
          </PropertyRow>
          {(finding.occurrenceCount ?? 0) > 1 && (
            <PropertyRow label={t('findings.properties.seenIn', 'Seen in')}>
              <span className="tabular-nums">
                {t('findings.properties.scansCount', '{count} scans', {
                  count: finding.occurrenceCount ?? 0,
                })}
              </span>
            </PropertyRow>
          )}
          {(finding.seenAgainCount ?? 0) > 0 && (
            <PropertyRow
              label={t('findings.properties.seenAgainAfterClose', 'Seen again after closing')}
            >
              <span className="tabular-nums" data-testid="seen-again-after-close">
                {t(
                  'findings.properties.seenAgainTimes',
                  '{count, plural, one {# time} other {# times}}',
                  { count: finding.seenAgainCount ?? 0 }
                )}
              </span>
            </PropertyRow>
          )}
          {(finding.decisionSeenCount ?? 0) > 0 &&
            ['false_positive', 'accepted', 'duplicate'].includes(finding.status) && (
              <PropertyRow label={t('findings.properties.seenSinceDecision', 'Seen again')}>
                <span data-testid="decision-seen-again">
                  <span className="tabular-nums">
                    {finding.status === 'false_positive'
                      ? t(
                          'findings.properties.seenSinceNotReal',
                          '{count, plural, one {# time} other {# times}} since it was marked not a real issue',
                          { count: finding.decisionSeenCount ?? 0 }
                        )
                      : finding.status === 'accepted'
                        ? t(
                            'findings.properties.seenSinceAccepted',
                            '{count, plural, one {# time} other {# times}} since the risk was accepted',
                            { count: finding.decisionSeenCount ?? 0 }
                          )
                        : t(
                            'findings.properties.seenSinceDuplicate',
                            '{count, plural, one {# time} other {# times}} since it was marked a duplicate',
                            { count: finding.decisionSeenCount ?? 0 }
                          )}
                  </span>
                  {finding.decisionLastSeenAt && (
                    <span className="block text-xs text-muted-foreground">
                      {t('findings.properties.seenSinceLast', 'Last seen')}{' '}
                      <RelativeTime date={finding.decisionLastSeenAt} />
                    </span>
                  )}
                </span>
              </PropertyRow>
            )}
          {finding.observation === 'stale' && (
            <PropertyRow label={t('findings.properties.observation', 'Observation')}>
              <span>
                {t(
                  'findings.observation.stale',
                  'Not seen in recent scans. This does not mean it is fixed'
                )}
              </span>
            </PropertyRow>
          )}
          {finding.validation && (
            <PropertyRow label={t('findings.properties.validation', 'Validation')}>
              <span>
                {finding.validation === 'not_reproducible'
                  ? t('findings.validation.not_reproducible', 'Not reproducible')
                  : t('findings.validation.reproducible', 'Reproducible')}
              </span>
            </PropertyRow>
          )}
          {finding.closureReason && (
            <PropertyRow label={t('findings.properties.closedAs', 'Closed as')}>
              <span className="inline-flex flex-wrap gap-x-2">
                <span>{closureReasonLabel(t, finding.closureReason)}</span>
                {finding.verification && (
                  <span className="text-muted-foreground">
                    {verificationLabel(t, finding.verification)}
                  </span>
                )}
              </span>
            </PropertyRow>
          )}
          <PropertyRow label={t('findings.properties.tickets', 'Tickets')}>
            <FindingTicketLinks findingId={finding.id} workItemUris={finding.workItemUris} />
          </PropertyRow>
          {tags.length > 0 && (
            <PropertyRow label={t('findings.properties.tags', 'Tags')}>
              <span className="flex flex-wrap gap-1 py-1">
                {tags.map((tag) => (
                  <Badge key={tag} variant="secondary" className="text-xs font-normal">
                    {tag}
                  </Badge>
                ))}
              </span>
            </PropertyRow>
          )}
          {!hideTriage && (
            <PropertyRow label={t('findings.properties.id', 'ID')}>
              <IdValue
                value={finding.id}
                copiedMessage={t('findings.properties.idCopied', 'ID copied')}
              />
            </PropertyRow>
          )}
        </PropertyGroup>
      </PropertyFold>
    </PropertyList>
  )
}
