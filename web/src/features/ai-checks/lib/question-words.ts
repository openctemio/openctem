import { normalizeSeverity, SEVERITY_LABEL_KEYS, SEVERITY_LABELS } from '@/lib/severity'
import type { AIQuestion } from '../api/use-ai-questions'

type T = (key: string, fallback: string, params?: Record<string, string>) => string

function severityWord(t: T, raw: string | undefined): string {
  const s = normalizeSeverity(raw)
  return s ? t(SEVERITY_LABEL_KEYS[s], SEVERITY_LABELS[s]) : ''
}

/**
 * What the AI answers, in words: never the name of a state. '' while there is
 * no answer.
 */
export function answerWords(
  t: T,
  q: Partial<Pick<AIQuestion, 'state' | 'verdict' | 'needs_look' | 'suggested_severity'>> & {
    finding?: { severity: string }
  }
): string {
  if (q.state === 'older') return t('aiWork.words.older', 'An older answer')
  switch (q.verdict) {
    case 'likely_false_positive':
      return t('aiWork.words.falseAlarm', 'Probably a false alarm')
    case 'cannot_tell':
      return t('aiWork.words.cannotTell', 'Not enough information')
    case 'real': {
      const now = severityWord(t, q.finding?.severity)
      const said = severityWord(t, q.suggested_severity)
      return q.needs_look && said && said !== now
        ? t('aiWork.words.severity', 'Should be {said}, not {now}', { said, now })
        : t('aiWork.words.real', 'Real')
    }
    default:
      return ''
  }
}

/** What became of an answer that waits for nobody; '' when there is nothing to add. */
export function outcomeWords(t: T, q: AIQuestion, name: string): string {
  switch (q.state) {
    case 'looked':
      return name
        ? t('aiWork.stands.looked', 'Kept as it is by {name}', { name })
        : t('aiWork.stands.lookedGone', 'Kept as it is')
    case 'waits_approval':
      return t('aiWork.words.waitsApproval', 'Waits for approval')
    case 'closed':
      return t('aiWork.words.closed', 'The finding is closed')
    default:
      return ''
  }
}
