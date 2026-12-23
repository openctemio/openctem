/** State history rows of an exposure as the shared ActivityPanel's events (text only). */
import { ArrowRightLeft } from 'lucide-react'
import type { ActivityItem } from '@/features/activity/types'
import type { ExposureStateHistory } from '@/lib/api/exposure-types'

type Translate = (key: string, fallback: string, vars?: Record<string, string | number>) => string

/** The entry the server writes with the second alert of an expiry (dueSoonNote). */
export const DUE_SOON_NOTE = 'Alert sent: 7 days or less left'

function stateWords(state: string, t: Translate) {
  return t(`exposures.state.${state}`, state.replace(/_/g, ' '))
}

function noteWords(reason: string, t: Translate) {
  return reason === DUE_SOON_NOTE ? t('exposures.history.dueSoon', DUE_SOON_NOTE) : reason
}

export function exposureHistoryItems(
  history: ExposureStateHistory[],
  t: Translate
): ActivityItem[] {
  return history.map((h) => {
    // An entry that keeps the state is about something else: its text is the event.
    const kept = h.previous_state === h.new_state && !!h.reason
    return {
      kind: 'event',
      id: h.id,
      at: h.created_at,
      actor: h.changed_by_user
        ? {
            id: h.changed_by_user.id,
            name:
              h.changed_by_user.name ||
              h.changed_by_user.email ||
              t('exposures.history.someone', 'Someone'),
            kind: 'user',
          }
        : { name: t('exposures.history.system', 'System'), kind: 'system' },
      icon: ArrowRightLeft,
      summary: kept
        ? noteWords(h.reason ?? '', t)
        : t('exposures.history.changedState', 'changed state {from} → {to}', {
            from: stateWords(h.previous_state, t),
            to: stateWords(h.new_state, t),
          }),
      detail: h.reason && !kept ? `“${h.reason}”` : undefined,
    }
  })
}
