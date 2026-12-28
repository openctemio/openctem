'use client'

import { useEffect, useLayoutEffect, useRef } from 'react'

import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import type { PageKey, SuggestionKey } from '../lib/page-context'
import { lastQuestion, type useAsk } from '../lib/use-ask'
import type { AssistantStatus } from '../types'
import { Answer } from './answer'
import { ProblemCard } from './problem-card'
import { Steps } from './steps'

/** The questions offered while nothing was asked (i18n `assistant.suggest.<key>`). */
export const SUGGESTION_TEXT: Record<SuggestionKey, string> = {
  findingPriority: 'Why does this finding have its priority?',
  findingOwner: 'Who should fix this finding?',
  findingElsewhere: 'Where else do we have this problem?',
  assetOpen: 'What is open on this asset?',
  assetOwner: 'Who owns this asset?',
  assetCoverage: 'When was this asset last scanned?',
  campaignOpen: 'What is still open in this campaign?',
  campaignNext: 'What is my next step in this campaign?',
  cveAffected: 'Which of our assets have this vulnerability?',
  cveFix: 'How do we fix this vulnerability?',
  scanLast: 'How did the last run of this scan go?',
  scanNext: 'When does this scan run next?',
  sensorState: 'Is this sensor working?',
  sensorScans: 'What did this sensor scan last?',
  scansFailed: 'Which scans failed last?',
  scansNext: 'Which scans run next?',
  priorityHow: 'How is the priority of a finding decided?',
  sensorsOffline: 'Which sensors are offline?',
  sensorAdd: 'How do I add a sensor?',
  assetsRisk: 'Which assets have the highest risk?',
  assetsScope: 'How much of our inventory is in scope?',
  assetImport: 'How do I import assets?',
  fixFirst: 'What should I fix first?',
  overdue: 'What is overdue?',
  openCritical: 'How many critical findings are open?',
}

/** The first sentence of an empty window, by page (i18n `assistant.first.<page>`). */
export const FIRST_TEXT: Record<PageKey, string> = {
  finding: 'What do you want to know about this finding?',
  asset: 'What do you want to know about this asset?',
  campaign: 'What do you want to know about this campaign?',
  vulnerability: 'What do you want to know about this vulnerability?',
  scan: 'What do you want to know about this scan?',
  sensor: 'What do you want to know about this sensor?',
  findings: 'What do you want to know about your findings?',
  assets: 'What do you want to know about your assets?',
  scans: 'What do you want to know about your scans?',
  sensors: 'What do you want to know about your sensors?',
  default: 'What do you want to know?',
}

/** What is missing, for somebody who can set it up. */
const SETUP: Record<string, string> = {
  no_model: 'ASSISTANT_NO_MODEL',
  ai_off: 'setup_ai',
  assistant_off: 'setup_assistant',
  no_ai_access: 'no_ai_access',
}

const IS_END_VISIBLE = 48 // px: this close to the end still counts as being there

/** The element that scrolls around `el`. */
function scrollerOf(el: HTMLElement | null): HTMLElement | null {
  let e = el?.parentElement ?? null
  while (e && !/auto|scroll/.test(getComputedStyle(e).overflowY)) e = e.parentElement
  return e
}

export function AssistantConversation({
  chat,
  status,
  page,
  suggestions,
  onAsk,
  onAgain,
}: {
  chat: ReturnType<typeof useAsk>
  status: AssistantStatus | undefined
  page: PageKey
  suggestions: readonly SuggestionKey[]
  onAsk: (question: string) => void
  onAgain: (question: string) => void
}) {
  const { t } = useTranslation()
  const end = useRef<HTMLDivElement>(null)
  const follows = useRef(true)
  const { messages, running, problem, loading } = chat
  const size = messages.length + (running?.steps.length ?? 0)

  // Whether the person is at the end: only then does the view follow new text.
  useEffect(() => {
    const box = scrollerOf(end.current)
    if (!box) return
    const see = () => {
      follows.current = box.scrollHeight - box.scrollTop - box.clientHeight < IS_END_VISIBLE
    }
    box.addEventListener('scroll', see, { passive: true })
    return () => box.removeEventListener('scroll', see)
  }, [loading, messages.length === 0]) // eslint-disable-line react-hooks/exhaustive-deps

  // Before the frame is drawn: a conversation that opens stands at its end at once.
  const asked = messages.at(-1)?.role === 'user'
  useLayoutEffect(() => {
    if (asked && running) follows.current = true // one's own question is always shown
    const box = scrollerOf(end.current)
    // The box itself, so the page behind it never moves.
    if (box && size > 0 && follows.current) box.scrollTop = box.scrollHeight
  }, [size, running, problem, asked])

  const budget = status?.reason === 'budget'
  const card = (p: NonNullable<typeof problem>, again?: () => void) => (
    <ProblemCard
      problem={p}
      resetsAt={status?.resets_at}
      canConfigure={status?.can_configure === true}
      onAgain={again}
    />
  )

  if (status && !status.enabled && !budget)
    return card({ code: SETUP[status.reason ?? ''] ?? SETUP.no_model })

  if (loading) {
    return (
      <div className="space-y-3" aria-hidden>
        <Skeleton className="ms-auto h-8 w-2/3" />
        <Skeleton className="h-20 w-full" />
      </div>
    )
  }

  if (messages.length === 0 && !running && !problem) {
    if (budget) return card({ code: 'ASSISTANT_BUDGET_USED' })
    return (
      <div className="space-y-4" data-testid="assistant-first">
        <div className="space-y-1">
          <p className="font-medium">{t(`assistant.first.${page}`, FIRST_TEXT[page])}</p>
          <p className="text-sm text-muted-foreground">
            {t('assistant.about', 'It reads only what you can open, and changes nothing.')}
          </p>
        </div>
        <ul className="space-y-2">
          {suggestions.map((key) => {
            const question = t(`assistant.suggest.${key}`, SUGGESTION_TEXT[key])
            return (
              <li key={key}>
                <button
                  type="button"
                  className="flex min-h-9 w-full items-center rounded-md border bg-background px-3 py-2 text-start text-sm font-medium hover:bg-hov"
                  onClick={() => onAsk(question)}
                >
                  {question}
                </button>
              </li>
            )
          })}
        </ul>
      </div>
    )
  }

  const question = lastQuestion(messages)
  const again = question && !running && !budget ? () => onAgain(question) : undefined
  const last = messages.at(-1)
  // An unfinished answer says itself what it read; the card says why it ended.
  return (
    <div className="space-y-6 duration-(--dur-fast) motion-safe:animate-in motion-safe:fade-in-0">
      {messages.map((m) =>
        m.role === 'user' ? (
          <div key={m.id} className="space-y-6">
            <p
              dir="auto"
              className="ms-auto w-fit max-w-[85%] rounded-md bg-muted px-3 py-2 text-sm whitespace-pre-wrap [overflow-wrap:anywhere]"
            >
              {m.content}
            </p>
            {m.problem && card(m.problem)}
          </div>
        ) : (
          <Answer
            key={m.id}
            message={m}
            quiet={problem !== null && m === last}
            onAsk={running || budget ? undefined : onAsk}
            onAgain={m === last ? again : undefined}
          />
        )
      )}
      {running && <Steps steps={running.steps} running />}
      {/* Said to a screen reader once, when the answer or the problem arrives. */}
      <div role="status">
        {running ? (
          <span className="sr-only">{t('assistant.working', 'Working…')}</span>
        ) : problem ? (
          card(problem, again)
        ) : null}
      </div>
      <div ref={end} />
    </div>
  )
}
