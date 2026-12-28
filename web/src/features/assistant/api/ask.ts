'use client'

import { csrfFetch, refreshSession } from '@/lib/api/client'
import { readEvents } from '../lib/event-stream'
import type { AssistantMessage, AssistantPage, AssistantStep } from '../types'
import { conversationUrl } from './use-assistant'

/** A question the API refused, or an answer that could not be read. */
export class AskError extends Error {
  constructor(
    readonly code: string,
    readonly retryAfterSeconds?: number
  ) {
    super(code)
    this.name = 'AskError'
  }
}

/** What the person has open: a record, or the filter of the findings list. */
export interface AskContext {
  page?: AssistantPage
  filter?: string
}

export interface AskHandlers {
  onStep: (step: AssistantStep) => void
  /** The answer, already checked by the API. */
  onAnswer: (message: AssistantMessage) => void
  /** Why the answer ended early, and whether the question counts. */
  onEnd: (code: string, counted: boolean) => void
}

/**
 * Asks a question and reports the answer as it is written. Aborting the
 * signal stops it at the API too. Resolves when the stream ends.
 */
export async function ask(
  conversationId: string,
  question: string,
  context: AskContext,
  handlers: AskHandlers,
  signal: AbortSignal
): Promise<void> {
  const send = () =>
    csrfFetch(`${conversationUrl(conversationId)}/messages`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
      body: JSON.stringify({ question, ...context }),
      signal,
    })

  let res = await send()
  if (!res.ok) {
    let refusal = await refusalOf(res)
    // The question was refused before it ran: a renewed session may ask once more.
    const renew = res.status === 401 || refusal.code === 'permissions_stale'
    if (renew && (await refreshSession())) {
      res = await send()
      if (!res.ok) refusal = await refusalOf(res)
    }
    if (!res.ok) throw refusal
  }
  if (!res.body) throw new AskError('STREAM_ERROR')

  let done = false
  for await (const { event, data } of readEvents(res.body)) {
    if (event === 'tool') handlers.onStep(data as AssistantStep)
    else if (event === 'answer') handlers.onAnswer(data as AssistantMessage)
    else if (event === 'error') {
      const end = data as { code: string; counted?: boolean }
      handlers.onEnd(end.code, end.counted === true)
    } else if (event === 'done') done = true
  }
  if (!done && !signal.aborted) throw new AskError('STREAM_ERROR')
}

async function refusalOf(res: Response): Promise<AskError> {
  const body = (await res.json().catch(() => null)) as { code?: string } | null
  const retry = Number(res.headers.get('retry-after'))
  return new AskError(body?.code || `HTTP_${res.status}`, retry > 0 ? retry : undefined)
}
