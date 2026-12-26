/** The words and the fix of each line on the page of one connection. */
import type { Translate } from '@/lib/api/error-message'
import { formatRelativePast } from '@/lib/format-date'
import type { HealthState } from '@/lib/health-colors'

import type { ConnectionProject, StatusLine } from '../api/use-ticketing-status'
import { statusLineProblem } from './connection-state'
import { connectionProblem } from './connection-status'

const P = 'ticketingIntegration.connection'

/**
 * The sign of a line: never good for something that was not checked, and a
 * question mark ('unknown') only for what is not known.
 */
export function lineSign(line: StatusLine): { state: HealthState; key: string } {
  if (line.code === 'none') return { state: 'off', key: `${P}.sign.none` }
  if (line.code === 'solved') return { state: 'off', key: `${P}.sign.solved` }
  if (line.code === 'off_ignored') return { state: 'off', key: `${P}.sign.off` }
  const state: Record<StatusLine['result'], HealthState> = {
    good: 'ok',
    problem: line.id === 'login' ? 'down' : 'warn',
    neutral: 'unknown',
    waiting: 'unknown',
    off: 'off',
  }
  return { state: state[line.result], key: `${P}.sign.${line.result}` }
}

/** The name of an issue type, or '' when only Jira's id (a number) is known. */
export const issueTypeName = (type: string | undefined): string =>
  type && !/^\d+$/.test(type) ? type : ''

/** The sentences of a line, the main one first. */
export function lineText(line: StatusLine, t: Translate, locale?: string): string[] {
  const time = formatRelativePast(line.at, locale) ?? ''
  if (line.code === 'after_login') return [t(`${P}.text.afterLogin`)]
  switch (line.id) {
    case 'login':
      if (line.result === 'good') return [t(`${P}.text.login.proven`, undefined, { time })]
      if (line.result === 'off')
        return [t(`${P}.text.login.${line.code === 'disconnected' ? 'disconnected' : 'disabled'}`)]
      if (line.code === 'old' && time) return [t(`${P}.text.login.old`, undefined, { time })]
      return line.code === 'failed' && time
        ? [statusLineProblem(line, t), t(`${P}.text.checkedAt`, undefined, { time })]
        : [statusLineProblem(line, t)]
    case 'rights':
      if (line.result === 'problem') {
        const count = (line.rights?.length ?? 0) + (line.more_rights ?? 0)
        return [statusLineProblem(line, t), t(`${P}.text.rights.ask`, undefined, { count })]
      }
      if (line.code === 'all') return [t(`${P}.text.rights.all`)]
      if (line.code === 'no_project') return [t(`${P}.text.rights.noProject`)]
      if (line.code === 'unchecked') return [t('ticketingIntegration.warning.rightsNotChecked')]
      return [t(`${P}.text.rights.old`)]
    case 'to_jira':
      if (line.result === 'off') return [t('ticketingIntegration.changes.off')]
      return [t(`${P}.text.toJira.${line.code === 'on_mapped' ? 'onMapped' : 'on'}`)]
    case 'from_jira':
      return [fromJiraText(line, t, time)]
    case 'last_ticket':
      return [
        line.code === 'none'
          ? t(`${P}.text.ticket.none`)
          : t(`${P}.text.ticket.created`, undefined, { time }),
      ]
    case 'last_problem':
      return lastProblemText(line, t, time)
  }
}

function fromJiraText(line: StatusLine, t: Translate, time: string): string {
  if (line.result === 'problem') return statusLineProblem(line, t)
  switch (line.code) {
    case 'webhook':
      return t('ticketingIntegration.changes.webhook', undefined, { time })
    case 'reading':
      return t('ticketingIntegration.changes.reading', undefined, {
        minutes: Math.round((line.every_seconds ?? 120) / 60),
        time,
      })
    case 'off_ignored':
      return t('ticketingIntegration.changes.offIgnored')
    case 'paused':
    case 'waiting':
    case 'starting':
      return t(`ticketingIntegration.changes.${line.code}`)
    default:
      return t('ticketingIntegration.changes.off')
  }
}

function lastProblemText(line: StatusLine, t: Translate, time: string): string[] {
  if (line.code === 'none') return [t(`${P}.text.problem.none`)]
  const type = issueTypeName(line.issue_type)
  const out = [
    statusLineProblem(line.code === 'solved' ? { ...line, code: 'refused' } : line, t),
    type
      ? t(`${P}.text.problem.typeAt`, undefined, { type, time })
      : t(`${P}.text.problem.at`, undefined, { time }),
  ]
  if (!type) out.push(t(`${P}.text.typeUnknown`))
  if (line.code === 'solved') out.push(t(`${P}.text.problem.solved`))
  if (line.waiting)
    out.push(t(`${P}.text.problem.findingsWait`, undefined, { count: line.waiting }))
  return out
}

export type LineFix = 'token' | 'project' | 'to_jira' | 'from_jira' | 'webhook'

/** The one thing that fixes a line and changes something here, or null. */
export function lineFix(line: StatusLine, t: Translate): LineFix | null {
  switch (line.id) {
    case 'login':
      if (line.result !== 'problem') return null
      return line.code !== 'failed' || connectionProblem(line, t, '').needsToken ? 'token' : null
    case 'rights':
      return line.code === 'no_project' ? 'project' : null
    case 'to_jira':
      return line.result === 'off' ? 'to_jira' : null
    case 'from_jira':
      if (line.code === 'off' || line.code === 'off_ignored') return 'from_jira'
      if (line.code === 'not_supported') return 'webhook'
      return line.code === 'no_project' ? 'project' : null
    default:
      return null
  }
}

/** The words of the token button: add, enter again or update, as in the row menu. */
export const tokenLabel = (line: StatusLine, t: Translate): string =>
  connectionProblem(line, t, '').actionLabel ?? t('ticketingIntegration.token.action')

/** The mapping that made the refused ticket, when there is exactly one. */
export function refusedMapping(line: StatusLine, projects: ConnectionProject[]): string | null {
  if (line.id !== 'last_problem' || line.code !== 'refused') return null
  const made = projects.filter(
    (p) => p.mapping_id && p.kind === line.kind && p.issue_type === line.issue_type
  )
  return made.length === 1 ? (made[0].mapping_id ?? null) : null
}
