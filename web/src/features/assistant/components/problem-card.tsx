'use client'

import type { ReactNode } from 'react'

import Link from '@/components/link'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { safeInternalHref } from '@/lib/safe-href'
import { formatDate, formatDateTime, formatTime } from '@/lib/app-locale'
import type { Problem } from '../lib/use-ask'

type T = ReturnType<typeof useTranslation>['t']

/** Title and next step of each way a question ends without an answer. */
const PROBLEMS: Record<string, readonly [key: string, title: string, hint: string]> = {
  provider_error: ['provider', 'The AI service did not answer', 'Ask again in a moment.'],
  provider_refused: ['refused', 'The AI service refused this question', 'Put it in other words.'],
  model_not_available: [
    'model',
    'The AI model is not available',
    'An owner or administrator chooses another one.',
  ],
  timeout: ['timeout', 'The answer took too long', 'Ask again, or ask for less at once.'],
  unreadable_reply: ['unreadable', 'The AI service gave no usable answer', 'Ask again.'],
  too_many_steps: ['steps', 'This question needs too many steps', 'Ask for less at once.'],
  too_many_records: ['records', 'This question uses too many records', 'Ask for less at once.'],
  canceled: ['stopped', 'Stopped', ''],
  offline: [
    'offline',
    'The connection was lost',
    'Your question is kept. Ask again when you are online.',
  ],
  ASSISTANT_LIMIT_REACHED: ['limit', 'You have reached your question limit', ''],
  ASSISTANT_BUDGET_USED: ['budget', 'The AI budget of your organization is used up', ''],
  budget: ['budget', 'The AI budget of your organization is used up', ''],
  ASSISTANT_BUSY: ['busy', 'Too many answers are being written', 'Ask again in a moment.'],
  ASSISTANT_ANSWER_RUNNING: [
    'running',
    'An answer is already being written here',
    'Wait for it, or stop it.',
  ],
  access_changed: [
    'access',
    'Your access changed while the answer was written',
    'Ask again to use your present access.',
  ],
  masking_changed: [
    'masking',
    'The masking setting changed while the answer was written',
    'Ask again.',
  ],
  hidden: [
    'hidden',
    'This answer is hidden',
    'You can no longer open some of the records it used.',
  ],
  gone: [
    'gone',
    'This conversation no longer exists',
    'Your question is kept. Ask it in a new one.',
  ],
  session_ended: ['session', 'You are signed out', 'Your question is kept.'],
  HTTP_401: ['session', 'You are signed out', 'Your question is kept.'],
  ASSISTANT_OFF: ['off', 'Your organization has turned this off', ''],
  assistant_off: ['off', 'Your organization has turned this off', ''],
  ASSISTANT_NO_MODEL: ['noModel', 'No AI model is set up', ''],
  setup_ai: ['setupAI', 'AI is not set up yet', 'Only administrators see this button until it is.'],
  setup_assistant: [
    'setupAssistant',
    'Nobody can ask yet',
    'Turn the assistant on in the settings. Only administrators see this button until then.',
  ],
}
const OTHER = ['other', 'Something went wrong', 'Ask again.'] as const

/** Codes a second try can help. */
const AGAIN = new Set([
  'provider_error',
  'provider_refused',
  'timeout',
  'unreadable_reply',
  'canceled',
  'offline',
  'ASSISTANT_BUSY',
  'access_changed',
  'masking_changed',
  'hidden',
  'gone',
])

/** Where an administrator changes what stopped the question. */
const SETTINGS: Record<string, readonly [key: string, label: string, href: string]> = {
  limit: ['changeLimit', 'Change the limit', '/settings/ai?tab=assistant'],
  budget: ['openLimits', 'AI limits', '/settings/ai?tab=limits'],
  model: ['openProvider', 'AI provider', '/settings/ai?tab=provider'],
  refused: ['openProvider', 'AI provider', '/settings/ai?tab=provider'],
  noModel: ['setUp', 'Set up AI', '/settings/ai'],
  setupAI: ['setUp', 'Set up AI', '/settings/ai'],
  setupAssistant: ['openSettings', 'Open the settings', '/settings/ai?tab=assistant'],
}

/** "15:20", with the day when it is another one. */
export function clock(at: number): string {
  const d = new Date(Math.ceil(at / 60_000) * 60_000)
  return d.toDateString() === new Date().toDateString() ? formatTime(d) : formatDateTime(d)
}

/** When the box opens again, in words; undefined when it is not closed for a time. */
export function reopens(t: T, at: { retryAt?: number; resetsAt?: string }): string | undefined {
  if (at.retryAt)
    return t('assistant.again.at', 'You can ask again at {time}.', { time: clock(at.retryAt) })
  if (at.resetsAt)
    return t('assistant.again.budget', 'It starts again on {date}.', {
      date: formatDate(at.resetsAt, { day: 'numeric', month: 'long' }),
    })
  return undefined
}

/** One card: what happened, whether it counted, what to do next. */
export function Card({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="space-y-1 rounded-md border p-3 text-sm" data-testid="assistant-card">
      <p className="font-medium">{title}</p>
      {children}
    </div>
  )
}

export function ProblemCard({
  problem,
  resetsAt,
  canConfigure,
  onAgain,
}: {
  problem: Problem
  resetsAt?: string
  canConfigure: boolean
  /** Asks the same question again; left out when another one follows it. */
  onAgain?: () => void
}) {
  const { t } = useTranslation()
  const [key, title, hint] = PROBLEMS[problem.code] ?? OTHER
  const when = reopens(t, {
    retryAt: problem.retryAt,
    resetsAt: key === 'budget' ? resetsAt : undefined,
  })
  const text = [
    hint && t(`assistant.card.${key}.hint`, hint),
    when,
    problem.counted === true && t('assistant.counted', 'This question counts against your limit.'),
    problem.counted === false &&
      t('assistant.notCounted', 'This question does not count against your limit.'),
  ].filter(Boolean)
  const setting = canConfigure ? SETTINGS[key] : undefined
  const again = onAgain && AGAIN.has(problem.code)
  return (
    <Card title={t(`assistant.card.${key}.title`, title)}>
      {text.length > 0 && <p className="text-muted-foreground">{text.join(' ')}</p>}
      {(again || setting || key === 'session') && (
        <div className="flex flex-wrap gap-2 pt-1">
          {again && (
            <Button size="sm" variant="outline" onClick={onAgain}>
              {t('assistant.askAgain', 'Ask again')}
            </Button>
          )}
          {key === 'session' && (
            <Button asChild size="sm" variant="outline">
              <Link href="/login">{t('assistant.signIn', 'Sign in')}</Link>
            </Button>
          )}
          {setting && (
            <Button asChild size="sm" variant="outline">
              <Link href={safeInternalHref(setting[2]) ?? '/settings/ai'}>
                {t(`assistant.${setting[0]}`, setting[1])}
              </Link>
            </Button>
          )}
        </div>
      )}
    </Card>
  )
}

export { PROBLEMS, SETTINGS }
