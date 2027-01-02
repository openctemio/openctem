/**
 * A finding's activity, mapped to the shared ActivityPanel model.
 *
 * Comments come from GET /findings/{id}/comments (the current text, the
 * Internal flag, "edited", reactions); everything else from the paged
 * activities feed. A `comment_added` activity is dropped when the comment
 * list has loaded, so a comment is never shown twice.
 *
 * Every string here is text: the panel renders summaries as text and comment
 * bodies through the sanitised markdown renderer only. Wording comes from the
 * catalog (`findings.activity.*`) through the caller's `t`; without one (tests)
 * it is English.
 */

import { actorDisplayName } from '@/features/shared/components/actor-name'
import {
  Trash2,
  AlertTriangle,
  ArrowRightLeft,
  Bot,
  Clock,
  Copy,
  FilePlus,
  Gauge,
  Link2,
  MessageSquare,
  Pencil,
  PlusCircle,
  Radar,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  UserCheck,
  UserMinus,
  UserPlus,
  Wrench,
  XCircle,
  type LucideIcon,
} from 'lucide-react'
import type {
  ActivityActor,
  ActivityCommentItem,
  ActivityEventItem,
  ActivityItem,
  ActivityReaction,
  ActivityTone,
} from '@/features/activity/types'
import type {
  ApiCommentReaction,
  ApiFindingComment,
  ApiFindingLastChange,
} from '../api/finding-api.types'
import { readVia, type ApiVia } from '@/features/shared/lib/via'
import { defaultLocale, getDictionary, translate, type TranslateVars } from '@/lib/i18n'
import { appLocale } from '@/lib/app-locale'
import { formatLocalized } from '@/lib/format-date'
import { formatCalendarDate } from '@/lib/format-metric'
import { activityReasonText } from './activity-reasons'
import { DISMISS_REASON_LABEL } from '@/features/closure-review/types'
import { FINDING_STATUS_CONFIG, SEVERITY_CONFIG, type Activity } from '../types'

export type ActivityT = (key: string, fallback?: string, vars?: TranslateVars) => string

const enT: ActivityT = (key, fallback, vars) =>
  translate(getDictionary(defaultLocale), key, fallback, vars)

function statusLabel(v: unknown, t: ActivityT): string | undefined {
  if (typeof v !== 'string' || !v) return undefined
  const known = FINDING_STATUS_CONFIG[v as keyof typeof FINDING_STATUS_CONFIG]
  return known ? t(`findings.status.${v}`, known.label) : v.replace(/_/g, ' ')
}

/** Only a status this version knows: an unknown code is not shown. */
function knownStatusLabel(v: unknown, t: ActivityT): string | undefined {
  return typeof v === 'string' && v in FINDING_STATUS_CONFIG ? statusLabel(v, t) : undefined
}

function severityLabel(v: unknown, t: ActivityT): string | undefined {
  if (typeof v !== 'string' || !v) return undefined
  const known = SEVERITY_CONFIG[v as keyof typeof SEVERITY_CONFIG]
  return known ? t(`severity.${v}`, known.label) : v
}

const UNSURE: Record<string, string> = {
  no_independent_evidence:
    'Nothing besides the finding’s own text speaks for a false positive, so the AI is unsure.',
  second_look_disagrees:
    'Asked again without the finding’s own text, the AI did not call it a false positive, so it is unsure.',
  second_look_missing:
    'The AI could not be asked a second time, so it is unsure about a false positive.',
}

/** Why an AI's false-positive opinion does not count (a code from the API). */
function unsureText(code: string | undefined, t: ActivityT): string | undefined {
  return code && code in UNSURE ? t(`findings.activity.aiUnsure.${code}`, UNSURE[code]) : undefined
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.trim() ? v.trim() : undefined
}

/** The AI agent behind an activity (`source_metadata.ai`), when it carries one. */
function aiAgentOf(a: Activity): { name: string; accountable: string[] } | undefined {
  const ai = a.metadata?.ai
  if (!ai || typeof ai !== 'object') return undefined
  const rec = ai as Record<string, unknown>
  const name = str(rec.ai_agent_name)
  if (!name) return undefined
  const accountable = Array.isArray(rec.accountable)
    ? rec.accountable
        .map((o) => str((o as Record<string, unknown> | null)?.name))
        .filter((n): n is string => !!n)
    : []
  return { name, accountable }
}

/** A person on record who has no name to show. */
const aMember = (t: ActivityT) => t('findings.activity.actor.member', 'A member')

/** Who answers for what an AI or an API key did, and the label of it. */
function labeledActor(
  via: ApiVia,
  known: { id?: string; name?: string },
  t: ActivityT
): ActivityActor {
  // Whoever answers for an AI agent that ran by itself did not do this.
  if (via.automatic) return { id: known.id, name: '', kind: 'user', via }
  const name = actorDisplayName(t, known.name || via.person?.name, via.former_member)
  return { id: known.id, name, kind: 'user', via }
}

export function findingActor(a: Activity, tr: ActivityT = enT): ActivityActor {
  const t = str(a.metadata?.actorType)
  // Scanners and integrations come through as actor_type with no person
  // behind them; the API mapper turns that into "Unknown User".
  if (t === 'scanner' || t === 'integration' || a.actor === 'system') {
    const source = str(a.metadata?.actorName) ?? str(a.metadata?.tool_name)
    const name =
      t === 'scanner'
        ? (source ?? tr('findings.activity.actor.scanner', 'Scanner'))
        : t === 'integration'
          ? (source ?? tr('findings.activity.actor.integration', 'Integration'))
          : tr('findings.activity.actor.system', 'System')
    return { name, kind: t === 'integration' ? 'integration' : 'system' }
  }
  if (a.actor === 'ai' || t === 'ai') {
    // The person who gave it the work comes first; without one, the AI agent.
    if (a.via?.automatic || a.via?.person?.name) return labeledActor(a.via, {}, tr)
    const ai = aiAgentOf(a)
    if (ai) return { name: ai.name, kind: 'ai', ai }
    // Rows written before AI agents carried their provenance.
    return { name: tr('activity.aiAssistant', 'AI assistant'), kind: 'ai' }
  }
  if (a.via) {
    // The API mapper names an entry without a person "Unknown User".
    const known = a.actor.id !== 'unknown'
    return labeledActor(
      a.via,
      known ? { id: a.actor.id, name: a.actor.name || aMember(tr) } : {},
      tr
    )
  }
  return {
    id: a.actor.id,
    // A person on record without a name to show is "A member"; an entry that
    // names nobody at all is "Someone".
    name:
      a.actor.name ||
      (a.actor.id && a.actor.id !== 'unknown'
        ? aMember(tr)
        : tr('findings.activity.actor.someone', 'Someone')),
    kind: 'user',
  }
}

/** How much later than the move the entry may be made before its time is shown. */
const LATE_MS = 60 * 1000

/**
 * When the move was made in the tracker (the entry itself is dated when it was
 * read), and which later move counts instead of it.
 */
function trackerMoveDetail(
  m: Record<string, unknown>,
  createdAt: string,
  t: ActivityT
): string | undefined {
  const when = (v: unknown) => {
    const at = str(v)
    return at ? formatLocalized(at, appLocale(), { time: true, fallback: '' }) : ''
  }
  const parts: string[] = []
  const moved = str(m.changed_at)
  const late = moved ? new Date(createdAt).getTime() - new Date(moved).getTime() > LATE_MS : false
  if (moved && (late || m.not_applied)) {
    parts.push(t('findings.activity.event.trackerMovedAt', undefined, { time: when(moved) }))
  }
  if (m.not_applied === 'later_move') {
    const name =
      m.later_own_move === true ? t('findings.activity.actor.platform') : str(m.later_user)
    const status = str(m.later_status)
    const time = when(m.later_at)
    if (name && status) {
      parts.push(t('findings.activity.event.trackerLaterMove', undefined, { name, status, time }))
    } else if (name) {
      parts.push(t('findings.activity.event.trackerLaterMoveBy', undefined, { name, time }))
    } else {
      parts.push(t('findings.activity.event.trackerLaterMoveAt', undefined, { time }))
    }
  }
  return parts.length > 0 ? parts.join(' ') : undefined
}

interface EventText {
  icon: LucideIcon
  tone?: ActivityTone
  summary: string
  detail?: string
  /** The summary is a whole sentence: no actor in front of it. */
  noActor?: boolean
}

/** The entries of a "Keep open": made, taken back, or overruled by a person. */
function keptOpenEvent(m: Record<string, unknown>, t: ActivityT): EventText | null {
  // A person looked again at a flagged decision and let it stand.
  if (m.action === 'kept') {
    return {
      icon: UserCheck,
      summary: t(
        'findings.activity.event.decisionKept',
        'looked at the decision again and kept it'
      ),
      detail: str(m.note),
    }
  }
  switch (m.event) {
    case 'kept_open': {
      const why = str(m.reason)
      const label =
        why && why in DISMISS_REASON_LABEL
          ? t(
              `findings.closureReview.reasons.${why}`,
              DISMISS_REASON_LABEL[why as keyof typeof DISMISS_REASON_LABEL]
            )
          : undefined
      return {
        icon: UserCheck,
        summary: t('findings.activity.event.keptOpen', 'kept it open'),
        detail: [label, str(m.note)].filter(Boolean).join('. ') || undefined,
      }
    }
    case 'kept_open_ended':
      return {
        icon: RotateCcw,
        summary: t('findings.activity.event.keptOpenEnded', 'stopped keeping it open'),
      }
    case 'kept_open_statement_fixed':
      return {
        icon: UserCheck,
        summary: t(
          'findings.activity.event.keptOpenStatementFixed',
          'left it open although a supplier says it is fixed: a person kept it open'
        ),
      }
    case 'kept_open_out_of_scope':
      return {
        icon: XCircle,
        summary: t(
          'findings.activity.event.keptOpenOutOfScope',
          'closed it although it was kept open: the asset was taken out of scope'
        ),
      }
    default:
      return null
  }
}

/** The tags an entry names, and how many more there were. */
function tagList(v: unknown, count: unknown): string {
  const tags = Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
  const more = typeof count === 'number' ? count - tags.length : 0
  return [...tags, ...(more > 0 ? [`+${more}`] : [])].join(', ')
}

function tagsEvent(m: Record<string, unknown>, t: ActivityT): EventText {
  const added = tagList(m.added, m.added_count)
  const removed = tagList(m.removed, m.removed_count)
  return {
    icon: RefreshCw,
    summary:
      added && removed
        ? t(
            'findings.activity.event.tagsChanged',
            'changed the tags: added {added}; removed {removed}',
            { added, removed }
          )
        : added
          ? t('findings.activity.event.tagsAdded', 'added tags: {added}', { added })
          : removed
            ? t('findings.activity.event.tagsRemoved', 'removed tags: {removed}', { removed })
            : t('findings.activity.event.tagsChangedBare', 'changed the tags'),
  }
}

/** The reason of a deadline set again, with both dates of a correction. */
function deadlineMoveDetail(
  m: Record<string, unknown>,
  reason: string | undefined,
  t: ActivityT
): string | undefined {
  const from = str(m.previous_sla_deadline)
  const to = str(m.sla_deadline)
  if (!str(m.reason)?.startsWith('platform_correction') || !from || !to) return reason
  const dates = t('findings.activity.event.slaMovedDates', 'From {from} to {to}', {
    from: formatCalendarDate(from, appLocale()),
    to: formatCalendarDate(to, appLocale()),
  })
  return reason ? `${reason}. ${dates}.` : dates
}

/** The one-line wording of a finding event, without the actor. Null only for an
 * edited comment, which says so itself. */
export function describeFindingEvent(a: Activity, t: ActivityT = enT): EventText | null {
  const raw = str(a.metadata?.activityType) ?? a.type
  const m = a.metadata ?? {}
  const from = statusLabel(a.previousValue, t)
  const to = statusLabel(a.newValue, t)
  const reason = activityReasonText(a.reason, t)

  switch (raw) {
    case 'created':
    case 'scan_detected': {
      const scan = str(m.scanName)
      return {
        icon: raw === 'scan_detected' ? Radar : PlusCircle,
        tone: 'info',
        summary:
          raw === 'scan_detected'
            ? scan
              ? t(
                  'findings.activity.event.detectedInScanNamed',
                  'detected this in a scan ({scan})',
                  { scan }
                )
              : t('findings.activity.event.detectedInScan', 'detected this in a scan')
            : t('findings.activity.event.recorded', 'recorded this finding'),
      }
    }
    case 'status_changed':
    case 'resolved':
    case 'triage_updated':
      return {
        icon: ArrowRightLeft,
        summary:
          from && to
            ? t('findings.activity.event.statusChanged', 'changed status {from} → {to}', {
                from,
                to,
              })
            : to
              ? t('findings.activity.event.statusSet', 'set status to {to}', { to })
              : t('findings.activity.event.statusChangedBare', 'changed the status'),
        detail: reason ?? (raw === 'resolved' ? str(a.content) : undefined),
      }
    case 'auto_resolved':
      return {
        icon: ShieldCheck,
        tone: 'success',
        summary: t(
          'findings.activity.event.autoResolved',
          'resolved it automatically (not found in the latest scan)'
        ),
      }
    case 'auto_reopened':
    case 'reopened':
      return {
        icon: RotateCcw,
        tone: 'warning',
        summary:
          raw === 'auto_reopened'
            ? t('findings.activity.event.autoReopened', 'reopened it (found again in a scan)')
            : t('findings.activity.event.reopened', 'reopened it'),
        detail: reason,
      }
    case 'decision_review': {
      const review = keptOpenEvent(m, t)
      if (review) return review
      return {
        icon: RefreshCw,
        summary: t(
          'findings.activity.event.decisionReview',
          'asked a person to look at the decision again'
        ),
        detail: reason,
      }
    }
    case 'severity_changed': {
      const sf = severityLabel(a.previousValue, t)
      const st = severityLabel(a.newValue, t)
      return {
        icon: Gauge,
        summary:
          sf && st
            ? t('findings.activity.event.severityChanged', 'changed severity {from} → {to}', {
                from: sf,
                to: st,
              })
            : t('findings.activity.event.severityChangedBare', 'changed the severity'),
        detail: reason,
      }
    }
    case 'assigned': {
      const who = str(m.assigneeName) ?? str(a.content)
      return {
        icon: UserPlus,
        summary: who
          ? t('findings.activity.event.assignedTo', 'assigned it to {who}', { who })
          : t('findings.activity.event.assigned', 'assigned it'),
      }
    }
    case 'unassigned': {
      const who = str(m.previousAssigneeName)
      return {
        icon: UserMinus,
        summary: who
          ? t('findings.activity.event.unassignedWho', 'unassigned {who}', { who })
          : t('findings.activity.event.unassigned', 'removed the assignee'),
      }
    }
    case 'reviewer_set': {
      const who = str(m.reviewer_name)
      return {
        icon: UserPlus,
        summary:
          m.reason === 'first_decision'
            ? t('findings.activity.event.reviewerFirst', 'checks it now, by the first decision')
            : m.reason === 'taken'
              ? t('findings.activity.event.reviewerTaken', 'took it to check')
              : who
                ? t('findings.activity.event.reviewerSetWho', 'gave it to {who} to check', { who })
                : t('findings.activity.event.reviewerSet', 'set who checks it'),
      }
    }
    case 'reviewer_cleared':
      return {
        icon: UserMinus,
        summary: t('findings.activity.event.reviewerCleared', 'left it without a reviewer'),
      }
    case 'sla_warning':
      return {
        icon: Clock,
        tone: 'warning',
        summary: t('findings.activity.event.slaWarning', 'flagged the SLA deadline as close'),
      }
    case 'sla_breach':
      return {
        icon: Clock,
        tone: 'destructive',
        summary: t('findings.activity.event.slaBreach', 'recorded an SLA breach'),
      }
    case 'linked':
    case 'unlinked': {
      const target = str(m.ticket_key) ?? str(m.ticket_id) ?? str(a.content)
      return {
        icon: Link2,
        summary:
          raw === 'linked'
            ? target
              ? t('findings.activity.event.linkedTarget', 'linked {target}', { target })
              : t('findings.activity.event.linkedTicket', 'linked a ticket')
            : str(m.reason) === 'issue_deleted' && target
              ? t('findings.activity.event.issueDeleted', 'saw {target} deleted in Jira', {
                  target,
                })
              : target
                ? t('findings.activity.event.unlinkedTarget', 'unlinked {target}', { target })
                : t('findings.activity.event.unlinkedTicket', 'unlinked a ticket'),
      }
    }
    case 'duplicate_marked':
      return {
        icon: Copy,
        // The finding that stays has the other one's id; its hold may change.
        summary: str(m.merged_from)
          ? t('findings.activity.event.mergedInto', 'merged a duplicate into it')
          : t('findings.activity.event.duplicate', 'marked it as a duplicate'),
        detail:
          m.hold === 'ended'
            ? t(
                'findings.activity.event.holdEndedByMerge',
                'No longer held for a check: the duplicate already counted as open.'
              )
            : m.hold === 'taken_over'
              ? t(
                  'findings.activity.event.holdTakenByMerge',
                  'Held for a check because the duplicate was held.'
                )
              : reason,
      }
    case 'issue_linked':
      return {
        icon: Link2,
        summary: t(
          'findings.activity.event.issueLinked',
          'linked it as the same issue as another finding'
        ),
      }
    case 'issue_unlinked':
      return {
        icon: Link2,
        summary: t('findings.activity.event.issueUnlinked', 'took it out of a same-issue group'),
      }
    case 'false_positive_marked':
      return {
        icon: XCircle,
        summary: t('findings.activity.event.falsePositive', 'marked it as a false positive'),
        detail: reason,
      }
    case 'evidence_added':
      return {
        icon: FilePlus,
        summary: str(a.content)
          ? t('findings.activity.event.evidenceAddedNamed', 'added evidence: {name}', {
              name: str(a.content) ?? '',
            })
          : t('findings.activity.event.evidenceAdded', 'added evidence'),
      }
    case 'remediation_started':
    case 'remediation_updated':
      return {
        icon: Wrench,
        summary:
          str(a.content) ??
          t('findings.activity.event.remediationUpdated', 'updated the remediation'),
      }
    case 'verified':
      return {
        icon: ShieldCheck,
        tone: 'success',
        summary: t('findings.activity.event.verified', 'verified the fix'),
      }
    case 'ai_triage_requested':
      return {
        icon: Bot,
        summary: t('findings.activity.event.aiTriageRequested', 'asked for an AI check'),
      }
    case 'ai_triage': {
      const sev = severityLabel(m.severity, t)
      return {
        icon: Bot,
        tone: 'info',
        summary: sev
          ? t(
              'findings.activity.event.aiTriageSuggests',
              'finished an AI check, suggests {severity}',
              { severity: sev }
            )
          : t('findings.activity.event.aiTriage', 'finished an AI check'),
        detail:
          [unsureText(str(m.false_positive_unsure), t), str(m.ai_recommendation)]
            .filter(Boolean)
            .join(' ') || undefined,
      }
    }
    case 'ai_triage_failed':
      return {
        icon: AlertTriangle,
        tone: 'destructive',
        summary: t('findings.activity.event.aiTriageFailed', 'could not finish the AI check'),
        detail: str(m.error_message),
      }
    case 'tracker_status_changed': {
      const tracker = trackerName(m)
      const key = str(m.issue_key) ?? ''
      const toStatus = str(m.to_status) ?? ''
      const fromStatus = str(m.from_status)
      return {
        icon: ArrowRightLeft,
        summary: fromStatus
          ? t(
              'findings.activity.event.trackerStatusFromTo',
              'moved {tracker} {key} from {from} to {to}',
              { tracker, key, from: fromStatus, to: toStatus }
            )
          : t('findings.activity.event.trackerStatusTo', 'moved {tracker} {key} to {to}', {
              tracker,
              key,
              to: toStatus,
            }),
        detail: trackerMoveDetail(m, a.createdAt, t),
      }
    }
    case 'comment_updated':
      // Not shown: the comment itself carries "edited".
      return null
    case 'comment_deleted':
      // Comments are append-only: a deleted one leaves this placeholder.
      return {
        icon: MessageSquare,
        summary: t('findings.activity.event.commentDeleted', 'deleted a comment'),
      }
    case 'sla_restarted':
      return {
        icon: Clock,
        summary: t('findings.activity.event.slaRestarted', 'The deadline starts again'),
        detail: t('findings.activity.reason.regression_detected_again'),
        noActor: true,
      }
    case 'sla_deadline_tightened':
      return {
        icon: Clock,
        summary: t('findings.activity.event.slaDeadlineTightened', 'moved the deadline earlier'),
        detail: reason,
      }
    case 'sla_rebaselined':
      return {
        icon: Clock,
        summary: t('findings.activity.event.slaRebaselined', 'set the deadline again'),
        detail: deadlineMoveDetail(m, reason, t),
      }
    case 'acceptance_expired':
      return {
        icon: Clock,
        summary: t('findings.activity.event.acceptanceExpired', 'ended the risk acceptance'),
        detail: reason,
      }
    case 'duplicate_unmarked':
      return {
        icon: Copy,
        summary: t('findings.activity.event.duplicateUnmarked', 'took back the duplicate mark'),
        detail: reason,
      }
    case 'detected_by_another_source':
      return {
        icon: Radar,
        summary: t(
          'findings.activity.event.detectedByAnotherSource',
          'recorded that another source found it too'
        ),
        detail: reason,
      }
    case 'location_changed':
      return {
        icon: RefreshCw,
        summary: t(
          'findings.activity.event.locationChanged',
          'recorded a new place for it on the asset'
        ),
        detail: reason,
      }
    case 'metadata_updated': {
      if (m.field === 'score_replaced')
        return {
          icon: RefreshCw,
          summary: t(
            'findings.activity.event.scoreReplaced',
            'replaced the CVSS score {from} with {to}',
            { from: String(m.old_cvss_score ?? ''), to: String(m.new_cvss_score ?? '') }
          ),
        }
      if (m.field === 'merged_details')
        return {
          icon: Pencil,
          summary: t(
            'findings.activity.event.mergedDetails',
            'kept what a person had set on the merged finding'
          ),
        }
      if (m.field === 'classification')
        return {
          icon: Pencil,
          summary: t(
            'findings.activity.event.classified',
            'changed the CVE, CVSS, CWE or OWASP values'
          ),
        }
      if (m.field === 'tags') return tagsEvent(m, t)
      const removed = str(m.removed_file)
      if (removed)
        return {
          icon: Trash2,
          summary: t('findings.activity.event.fileDeleted', 'deleted the file {name}', {
            name: removed,
          }),
        }
      return {
        icon: RefreshCw,
        summary: t('findings.activity.event.metadataUpdated', 'updated its details'),
        detail: reason,
      }
    }
    case 'severity_source_changed':
      return {
        icon: Gauge,
        summary: t(
          'findings.activity.event.severitySourceChanged',
          'reported another severity; the one a person set stays'
        ),
        detail: reason,
      }
    case 'severity_change_rejected':
      return {
        icon: Gauge,
        summary: t(
          'findings.activity.event.severityChangeRejected',
          'rejected the severity change'
        ),
        detail: reason,
      }
    case 'severity_change_canceled':
      return {
        icon: Gauge,
        summary: t(
          'findings.activity.event.severityChangeCanceled',
          'withdrew the severity change'
        ),
        detail: reason,
      }
    case 'approval_approved':
      return {
        icon: ShieldCheck,
        summary: t('findings.activity.event.approvalApproved', 'approved the request'),
        detail: reason,
      }
    case 'approval_rejected':
      return {
        icon: XCircle,
        summary: t('findings.activity.event.approvalRejected', 'rejected the request'),
        detail: reason,
      }
    case 'approval_signed':
      return {
        icon: ShieldCheck,
        summary: t('findings.activity.event.approvalSigned', 'signed off on the request'),
        detail: reason,
      }
    case 'severity_change_requested': {
      const wanted = severityLabel(m.requested_severity, t)
      return {
        icon: Gauge,
        summary: wanted
          ? t(
              'findings.activity.event.severityChangeRequestedTo',
              'asked to change the severity to {to}',
              { to: wanted }
            )
          : t('findings.activity.event.severityChangeRequested', 'asked to change the severity'),
        detail: reason,
      }
    }
    case 'approval_requested': {
      const wanted = knownStatusLabel(m.requested_status, t)
      return {
        icon: UserCheck,
        summary: wanted
          ? t('findings.activity.event.approvalRequestedTo', 'asked for approval: {to}', {
              to: wanted,
            })
          : t('findings.activity.event.approvalRequested', 'asked for approval'),
        detail: reason ?? activityReasonText(str(m.closure_reason), t),
      }
    }
    case 'approval_canceled':
      return {
        icon: XCircle,
        summary:
          m.approval_status === 'expired'
            ? t('findings.activity.event.approvalExpired', 'ended the request: its time was up')
            : t('findings.activity.event.approvalCanceled', 'withdrew the request'),
        detail: reason,
      }
    case 'remediation_task_changed': {
      const task = str(m.task_title)
      const left = m.operation === 'left'
      return {
        icon: Wrench,
        summary: task
          ? left
            ? t('findings.activity.event.taskLeft', 'took it out of the task {task}', { task })
            : t('findings.activity.event.taskJoined', 'put it in the task {task}', { task })
          : t('findings.activity.event.taskChanged', 'changed its remediation task'),
        detail: reason,
      }
    }
    default: {
      // Retest and evidence entries bring their text (retest-activity.ts). A type
      // without one is still history: it gets a neutral sentence, never the code.
      const summary =
        str(a.content) ?? t('findings.activity.event.changedFinding', 'changed this finding')
      return { icon: RefreshCw, summary }
    }
  }
}

/**
 * What a finding's last change did, in the words of the history. The list and
 * the finding carry only the type and the move, so an entry that needs more
 * than that is worded here.
 */
export function lastChangeWords(change: ApiFindingLastChange, t: ActivityT = enT): string {
  const moved = !!change.from && !!change.to
  switch (change.what) {
    case 'comment_added':
      return t('findings.activity.event.commentAdded', 'added a comment')
    case 'comment_updated':
      return t('findings.activity.event.commentEdited', 'edited a comment')
    case 'tracker_comment':
      return t('findings.activity.event.trackerCommented', 'copied a comment from the ticket')
    case 'retest_requested':
      return t('findings.activity.event.retestRequested', 'asked for a retest')
    case 'retest_completed':
      if (!moved) return t('findings.activity.event.retestDone', 'finished a retest')
      break
    case 'tracker_status_changed':
      if (!moved) return t('findings.activity.event.ticketMoved', 'moved the ticket')
      break
  }
  const type =
    change.what === 'retest_completed' || change.what === 'tracker_status_changed'
      ? 'status_changed'
      : change.what
  const event = describeFindingEvent(
    {
      id: '',
      type: 'status_changed',
      actor: 'system',
      createdAt: change.at,
      metadata: { activityType: type },
      previousValue: change.from,
      newValue: change.to,
    },
    t
  )
  return event?.summary ?? t('findings.activity.event.changedFinding', 'changed this finding')
}

export function toActivityReactions(list: ApiCommentReaction[] | undefined): ActivityReaction[] {
  return (list ?? []).map((r) => ({
    emoji: r.emoji,
    count: r.count,
    reactedByMe: !!r.reacted_by_me,
    sampleUsers: (r.sample_users ?? []).map((u) => ({ id: u.id, name: u.name })),
  }))
}

export function commentToItem(
  c: ApiFindingComment,
  t: ActivityT = enT,
  via: ApiVia | undefined = readVia(c.via)
): ActivityCommentItem {
  const edited =
    c.edited ??
    (!!c.updated_at && new Date(c.updated_at).getTime() - new Date(c.created_at).getTime() > 1000)
  return {
    kind: 'comment',
    id: `comment-${c.id}`,
    commentId: c.id,
    at: c.created_at,
    actor: via
      ? labeledActor(via, { id: c.author_id, name: c.author_name || aMember(t) }, t)
      : {
          id: c.author_id,
          name: c.author_name || (c.author_id ? aMember(t) : ''),
          kind: 'user',
        },
    body: c.content,
    internal: !!c.is_internal,
    editedAt: edited ? c.updated_at : undefined,
    reactions: toActivityReactions(c.reactions),
  }
}

/** Tracker names shown on copied history. */
const TRACKER_NAMES: Record<string, string> = { jira: 'Jira' }

function trackerName(m: Record<string, unknown>): string {
  const p = str(m.provider) ?? ''
  return TRACKER_NAMES[p] ?? p
}

/** A comment copied from a linked tracker issue: read-only, masked text. */
function trackerCommentItem(a: Activity, t: ActivityT): ActivityCommentItem {
  const m = a.metadata ?? {}
  return {
    kind: 'comment',
    id: a.id,
    at:
      str(m.posted_at) && !Number.isNaN(Date.parse(str(m.posted_at)!))
        ? str(m.posted_at)!
        : a.createdAt,
    actor: {
      name: str(m.author_name) ?? t('findings.activity.actor.integration', 'Integration'),
      kind: 'integration',
    },
    body: a.content ?? '',
    fromTracker: { name: trackerName(m), issueKey: str(m.issue_key) },
  }
}

/** An activity row that is a comment (when the comment list is not loaded). */
function activityToComment(a: Activity, opts: FindingActivityItemOptions): ActivityCommentItem {
  const content = a.content ?? ''
  return {
    kind: 'comment',
    id: a.id,
    commentId: str(a.metadata?.comment_id),
    at: a.createdAt,
    actor: findingActor(a, opts.t),
    body: content,
    internal: a.metadata?.is_internal === true,
    visibility: opts.visibility
      ? a.metadata?.visibility === 'client'
        ? 'client'
        : 'team'
      : undefined,
    // The API stores a 100-character preview when it has no full text.
    truncated: !a.metadata?.content && !!a.metadata?.preview,
  }
}

export interface FindingActivityItemOptions {
  /** A pentest finding: comments carry their client visibility badge. */
  visibility?: boolean
  /** The page's translator (`useTranslation().t`); English without one. */
  t?: ActivityT
}

export function toFindingActivityItems(
  activities: Activity[],
  comments: ApiFindingComment[] | undefined,
  opts: FindingActivityItemOptions = {}
): ActivityItem[] {
  const out: ActivityItem[] = []
  const haveComments = Array.isArray(comments)
  // A comment older than labels has one on its activity row only.
  const via = new Map<string, ApiVia>()
  for (const a of activities) {
    const id = str(a.metadata?.comment_id)
    if (id && a.via) via.set(id, a.via)
  }
  for (const a of activities) {
    const raw = str(a.metadata?.activityType)
    if (raw === 'tracker_comment') {
      out.push(trackerCommentItem(a, opts.t ?? enT))
      continue
    }
    const isComment = a.type === 'comment' || a.type === 'internal_note'
    if (isComment && (raw === undefined || raw === 'comment_added')) {
      // A deleted comment's text is withheld by the API; its comment_deleted
      // entry is the placeholder.
      if (!haveComments && a.metadata?.deleted !== true) out.push(activityToComment(a, opts))
      continue
    }
    const text = describeFindingEvent(a, opts.t)
    if (!text) continue
    // "Recorded by Trivy" reads better as "Trivy recorded this finding".
    const recordedBy = a.type === 'created' ? /^Recorded by (.+)$/.exec(a.content ?? '') : null
    const ev: ActivityEventItem = {
      kind: 'event',
      id: a.id,
      at: a.createdAt,
      actor: text.noActor
        ? { name: '', kind: 'system' }
        : recordedBy
          ? { name: recordedBy[1], kind: 'system' }
          : raw === 'tracker_status_changed' && a.metadata?.own_move === true
            ? { name: (opts.t ?? enT)('findings.activity.actor.platform'), kind: 'system' }
            : raw === 'tracker_status_changed'
              ? {
                  name:
                    str(a.metadata?.tracker_user) ??
                    (trackerName(a.metadata ?? {}) ||
                      (opts.t ?? enT)('findings.activity.actor.integration', 'Integration')),
                  kind: 'integration',
                }
              : findingActor(a, opts.t),
      icon: text.icon ?? MessageSquare,
      tone: text.tone,
      summary: text.summary,
      detail: text.detail,
    }
    out.push(ev)
  }
  if (haveComments) {
    // A status change also writes a comment row; its note is the event's detail.
    for (const c of comments!) {
      if (c.is_status_change) continue
      const item = commentToItem(c, opts.t, readVia(c.via) ?? via.get(c.id))
      if (opts.visibility) item.visibility = c.visibility === 'client' ? 'client' : 'team'
      out.push(item)
    }
  }
  return out
}
