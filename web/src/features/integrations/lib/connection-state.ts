/** Words for the state of a ticketing connection (never a code or an id). */
import type { Translate } from '@/lib/api/error-message'
import type { HealthState } from '@/lib/health-colors'

import type { ConnectionStatus, StatusLine } from '../api/use-ticketing-status'
import { connectionProblem } from './connection-status'

type ListState = ConnectionStatus['state'] | 'unchecked' | 'untested'

export const CONNECTION_STATE_HEALTH: Record<ListState, HealthState> = {
  working: 'ok',
  needs_attention: 'warn',
  not_working: 'down',
  disconnected: 'off',
  unchecked: 'unknown',
  untested: 'unknown',
}

/** How the list shows a connection: an old proof, or none yet, is no alarm there. */
export function listState(s: ConnectionStatus): ListState {
  if (s.state !== 'needs_attention' || s.lines.some((l) => l.result === 'problem')) return s.state
  const login = s.lines.find((l) => l.id === 'login')
  return login?.code === 'never' || login?.code === 'no_answer' ? 'untested' : 'unchecked'
}

/** Counted as needing attention in the list. */
export function needsAttention(s: ConnectionStatus | undefined): boolean {
  return !!s && ['needs_attention', 'not_working'].includes(listState(s))
}

const RIGHTS = new Set(['see_project', 'create_issues', 'add_comments', 'move_issues'])

/** The sentence of a line that needs attention. */
export function statusLineProblem(line: StatusLine, t: Translate): string {
  switch (line.id) {
    case 'login':
      if (line.code === 'failed')
        return connectionProblem(line, t, t('errors.INTEGRATION_TEST_FAILED')).message
      if (line.code === 'refused_reading')
        return t('ticketingIntegration.changes.problem.login_refused')
      if (line.code === 'no_token') return t('ticketingIntegration.changes.problem.no_token')
      if (line.code === 'no_answer') return t('ticketingIntegration.warning.noAnswer')
      return t(`ticketingIntegration.state.login.${line.code === 'never' ? 'never' : 'old'}`)
    case 'rights': {
      const known = (line.rights ?? []).filter((r) => RIGHTS.has(r))
      if (known.length === 0) return t('ticketingIntegration.state.rights.unnamed')
      const rights = known.map((r) => t(`ticketingIntegration.right.${r}`)).join(', ')
      return t(
        line.more_rights
          ? 'ticketingIntegration.state.rights.missingMore'
          : 'ticketingIntegration.state.rights.missing',
        undefined,
        { rights }
      )
    }
    case 'from_jira':
      return t(`ticketingIntegration.changes.problem.${line.code}`, undefined, {
        project: line.project ?? '',
      })
    default:
      return line.code === 'refused' && line.fields?.length
        ? t('ticketingIntegration.state.refused', undefined, { fields: line.fields.join(', ') })
        : line.code === 'refused'
          ? t('ticketingIntegration.state.refusedPlain')
          : t('ticketingIntegration.state.waiting')
  }
}

/** Why a connection does not simply work: its first problem, else an old login. */
export function connectionCause(s: ConnectionStatus | undefined, t: Translate): string | null {
  if (!s || s.state === 'working' || s.state === 'disconnected') return null
  const line =
    s.lines.find((l) => l.result === 'problem') ??
    s.lines.find((l) => l.id === 'login' && l.result === 'neutral')
  return line ? statusLineProblem(line, t) : null
}
