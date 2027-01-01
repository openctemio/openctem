'use client'

/**
 * The centre of triage mode: what the finding is, how sure we are it is
 * still there, and the four facts a decision rests on (asset, exploitation,
 * SLA, owner), why it has its priority and what fixes it (the drawer's two
 * blocks, from the same read), then its evidence. Every value from the finding is untrusted
 * text and rendered as text. Evidence shows the masked snippet the finding
 * carries; the tool's evidence items load only when asked for (`e`), so
 * moving to the next finding costs one read.
 * Design: research/234 §5.2.
 */

import { ChevronDown, ExternalLink } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { SeverityBadge } from '@/features/shared'
import type { Severity } from '@/features/shared/types'
import { SlaStatusBadge } from '@/features/sla/components/sla-status-badge'
import { formatRelativeTime, formatTimeAgo } from '@/lib/format-metric'
import { toDisplayText } from '@/lib/untrusted-text'
import { Skeleton } from '@/components/ui/skeleton'
import { formatEpssScore } from '@/lib/epss'
import type { ApiFinding } from '../../api/finding-api.types'
import { useFindingEvidenceItems } from '../../api/use-finding-evidence-items'
import { displayTitle } from '../../lib/finding-display'
import { findingDescription, toFindingDetail } from '../../lib/finding-detail'
import { ExploitSignals } from '../exploit-signals'
import { PriorityClassBadge } from '../priority-class-badge'
import { FindingStatusBadge } from '../finding-status-badge'
import { FindingEvidenceItems } from '../detail/finding-evidence-items'
import { FindingFixCard } from '../detail/finding-fix-card'
import { FindingWhyItMatters } from '../detail/finding-why-it-matters'
import {
  FindingCodeLocation,
  codeLocationOf,
  hasCodeLocation,
} from '../detail/finding-code-location'
import { Kbd } from './kbd'

/** Multi-line untrusted text: each line made safe on its own, the breaks kept. */
function displayLines(value: string, max: number): string {
  return value
    .slice(0, max)
    .split(/\r?\n/)
    .map((line) => toDisplayText(line, max))
    .join('\n')
}

/** One label and value row of the facts list: label column, value column, at every width. */
function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid min-w-0 grid-cols-[7rem_minmax(0,1fr)] gap-x-4 gap-y-0.5 sm:grid-cols-[9rem_minmax(0,1fr)]">
      <dt className="text-sm text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm">{children}</dd>
    </div>
  )
}

export function TriageFindingSkeleton() {
  return (
    <div className="space-y-4" aria-busy data-testid="triage-finding-loading">
      <Skeleton className="h-5 w-64" />
      <Skeleton className="h-7 w-3/4" />
      <Skeleton className="h-4 w-1/2" />
      <Skeleton className="h-20 w-full rounded-lg" />
      <Skeleton className="h-32 w-full rounded-lg" />
    </div>
  )
}

export function TriageFindingView({
  finding,
  showEvidence,
  onToggleEvidence,
  onOpenPage,
  note,
  advisory,
}: {
  finding: ApiFinding
  showEvidence: boolean
  /** The Evidence button and `e`: load and show the tool's evidence items. */
  onToggleEvidence: () => void
  /** The Full page button and Enter. */
  onOpenPage: () => void
  /** The AI suggestion card, under the evidence. */
  advisory?: React.ReactNode
  /** A notice about this finding (changed by someone else, pending approval). */
  note?: React.ReactNode
}) {
  const { t, locale } = useTranslation()
  const detail = toFindingDetail(finding)
  const title = toDisplayText(displayTitle(detail, t) || finding.rule_id || finding.id, 500)
  const desc = findingDescription(detail).text
  const asset = finding.asset
  const lastSeen = finding.last_seen_at
  const firstSeen = finding.first_detected_at || finding.created_at
  const tool = finding.last_seen_tool || finding.tool_name
  const location = codeLocationOf(detail)
  const { data: evidence, isLoading: evidenceLoading } = useFindingEvidenceItems(
    showEvidence ? finding.id : null
  )
  const evidenceItems = evidence?.data ?? []

  return (
    <article className="min-w-0 space-y-4" aria-labelledby="triage-finding-title">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <PriorityClassBadge
            priorityClass={finding.priority_class}
            showWord
            assetId={finding.asset_id}
          />
          {typeof finding.rank === 'number' && (
            <span className="font-mono text-xs text-muted-foreground tabular-nums">
              {t('findings.triageMode.rank', 'rank {rank}', { rank: Math.round(finding.rank) })}
            </span>
          )}
          <SeverityBadge severity={finding.severity as Severity} />
          <FindingStatusBadge status={finding.status} />
          <ExploitSignals
            isInKev={finding.is_in_kev}
            kevDueDate={finding.kev_due_date}
            kevRansomware={finding.kev_ransomware}
            epssScore={finding.epss_score}
          />
          {finding.cve_id && (
            <span className="rounded border px-1.5 py-0.5 font-mono text-xs">
              {toDisplayText(finding.cve_id, 40)}
            </span>
          )}
          {(finding.cwe_ids ?? []).slice(0, 3).map((cwe) => (
            <span key={cwe} className="rounded border px-1.5 py-0.5 font-mono text-xs">
              {toDisplayText(cwe, 20)}
            </span>
          ))}
        </div>
        <Button
          type="button"
          variant="outline"
          onClick={onOpenPage}
          aria-keyshortcuts="Enter"
          className="ms-auto"
          data-triage-action="openPage"
        >
          <ExternalLink aria-hidden />
          {t('findings.triageMode.action.openPage', 'Full page')}
          {/* i18n-ok: the name printed on the key cap */}
          <Kbd className="max-sm:hidden">Enter</Kbd>
        </Button>
      </div>

      <h2
        id="triage-finding-title"
        dir="auto"
        className="text-dialog tracking-tight [unicode-bidi:isolate]"
      >
        {title}
      </h2>

      {desc && (
        <p dir="auto" className="line-clamp-4 text-sm whitespace-pre-line [unicode-bidi:isolate]">
          {displayLines(desc, 2000)}
        </p>
      )}

      {note}

      <dl className="grid gap-2">
        <Fact label={t('findings.triageMode.fact.asset', 'Asset')}>
          {asset?.name ? (
            <span className="flex min-w-0 flex-wrap items-center gap-1.5">
              <span dir="auto" className="min-w-0 font-medium break-words [unicode-bidi:isolate]">
                {toDisplayText(asset.name, 200)}
              </span>
              {asset.is_internet_accessible && (
                <span className="rounded border px-1 font-mono text-xs font-semibold">
                  {t('findings.triageMode.internet', 'Internet')}
                </span>
              )}
              {asset.criticality && (
                <span className="text-xs text-muted-foreground">
                  {t(`criticality.${asset.criticality}`, asset.criticality)}
                </span>
              )}
            </span>
          ) : (
            <span className="text-muted-foreground">
              {t('findings.triageMode.noAsset', 'No asset')}
            </span>
          )}
        </Fact>
        <Fact label={t('findings.triageMode.fact.owner', 'Assignee')}>
          {finding.assigned_to_user?.name || finding.assigned_to_user?.email ? (
            <span dir="auto" className="break-words [unicode-bidi:isolate]">
              {toDisplayText(
                finding.assigned_to_user?.name || finding.assigned_to_user?.email,
                120
              )}
            </span>
          ) : (
            <span className="text-muted-foreground">
              {t('findings.triageMode.unassigned', 'Unassigned')}
            </span>
          )}
        </Fact>
        <Fact label={t('findings.triageMode.fact.sla', 'SLA')}>
          <span className="flex flex-wrap items-center gap-1.5">
            <SlaStatusBadge status={finding.sla_status} />
            {finding.sla_deadline && (
              <span className="text-xs text-muted-foreground">
                {formatRelativeTime(finding.sla_deadline, locale)}
              </span>
            )}
          </span>
        </Fact>
        <Fact label={t('findings.triageMode.fact.exploitation', 'Exploitation')}>
          {finding.is_in_kev || typeof finding.epss_score === 'number' ? (
            <span className="flex flex-wrap items-center gap-1.5">
              {typeof finding.epss_score === 'number' && (
                <span className="font-mono tabular-nums">
                  {t('findings.triageMode.epss', 'EPSS {value}', {
                    value: formatEpssScore(finding.epss_score),
                  })}
                </span>
              )}
              {finding.is_in_kev && (
                <span className="rounded border px-1 font-mono text-xs font-semibold">
                  {t('findings.triageMode.kev', 'KEV')}
                </span>
              )}
            </span>
          ) : (
            <span className="text-muted-foreground">
              {t('findings.triageMode.noSignal', 'No signal')}
            </span>
          )}
        </Fact>
        {tool && (
          <Fact label={t('findings.triageMode.fact.foundBy', 'Found by')}>
            <span dir="auto" className="break-words [unicode-bidi:isolate]">
              {toDisplayText(tool, 60)}
            </span>
          </Fact>
        )}
        <Fact label={t('findings.triageMode.fact.seen', 'Seen')}>
          {lastSeen
            ? t('findings.triageMode.lastSeen', 'Last seen {when}. First seen {first}.', {
                when: formatTimeAgo(lastSeen, locale),
                first: formatTimeAgo(firstSeen, locale),
              })
            : t('findings.triageMode.firstSeen', 'First seen {first}.', {
                first: formatTimeAgo(firstSeen, locale),
              })}
        </Fact>
      </dl>

      {/* What the decision rests on: the drawer's blocks, no read of their own. */}
      <FindingWhyItMatters finding={detail} compact flat sla={false} />
      <FindingFixCard finding={detail} compact flat />

      <section aria-labelledby="triage-evidence-title" className="space-y-2">
        <h3 id="triage-evidence-title" className="sr-only">
          {t('findings.triageMode.evidence', 'Evidence')}
        </h3>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Button
            type="button"
            variant="outline"
            onClick={onToggleEvidence}
            aria-expanded={showEvidence}
            aria-keyshortcuts="e"
            data-triage-action="evidence"
          >
            {t('findings.triageMode.action.evidence', 'Evidence')}
            <Kbd className="max-sm:hidden">e</Kbd>
            <ChevronDown className={showEvidence ? 'rotate-180' : undefined} aria-hidden />
          </Button>
          <span className="text-xs text-muted-foreground">
            {t(
              'findings.triageMode.evidenceMasked',
              'Values are masked. Revealing one needs permission and is audited.'
            )}
          </span>
        </div>
        {hasCodeLocation(location) ? (
          <FindingCodeLocation location={location} compact />
        ) : (
          !showEvidence && (
            <p className="text-sm text-muted-foreground">
              {t('findings.triageMode.noSnippet', 'No snippet on this finding.')}
            </p>
          )
        )}
        {showEvidence &&
          (evidenceLoading ? (
            <Skeleton className="h-16 w-full" />
          ) : evidenceItems.length > 0 ? (
            <FindingEvidenceItems findingId={finding.id} items={evidenceItems} />
          ) : (
            <p className="text-sm text-muted-foreground">
              {t('findings.triageMode.noEvidenceItems', 'The tools attached no evidence items.')}
            </p>
          ))}
      </section>
      {advisory}
    </article>
  )
}
