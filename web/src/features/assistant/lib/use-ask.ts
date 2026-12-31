'use client'

import { useCallback, useEffect, useRef, useState } from 'react'

import { mutate as globalMutate } from '@/lib/swr-mutate'
import { ask, AskError, type AskContext } from '../api/ask'
import { readConversation, startConversation } from '../api/use-assistant'
import type { AssistantMessage, AssistantStep } from '../types'
import { readKept, writeKept } from './keep'
import { ASSISTANT_STATUS_URL } from './status-key'

/** Why a question has no answer. */
export interface Problem {
  code: string
  /** The question counts against the person's limit. */
  counted?: boolean
  /** When asking works again (epoch ms). */
  retryAt?: number
}

/** A message in the panel; a question without an answer keeps the reason. */
export type PanelMessage = AssistantMessage & { problem?: Problem }

export interface AskState {
  conversationId: string | null
  messages: PanelMessage[]
  /** The answer being written: what it has read so far. */
  running: { steps: AssistantStep[] } | null
  /** Why the last question got no answer, or the answer ended early. */
  problem: Problem | null
  loading: boolean
}

const EMPTY: AskState = {
  conversationId: null,
  messages: [],
  running: null,
  problem: null,
  loading: false,
}

/** Codes after which the AI status is asked for again: it closes the box. */
const CLOSING = new Set([
  'ASSISTANT_BUDGET_USED',
  'ASSISTANT_OWN_LIMIT_USED',
  'ASSISTANT_OFF',
  'ASSISTANT_NO_MODEL',
  'assistant_off',
  'AI_ACCESS_REQUIRED',
  'no_ai_access',
])

const problemOf = (err: unknown, gone = false): Problem => {
  if (err instanceof AskError)
    return {
      code: err.code,
      retryAt: err.retryAfterSeconds ? Date.now() + err.retryAfterSeconds * 1000 : undefined,
    }
  const e = err as { code?: string; statusCode?: number; status?: number } | null
  if (gone && (e?.statusCode === 404 || e?.status === 404)) return { code: 'gone' }
  // fetch rejects with a TypeError when there is no connection.
  if (err instanceof TypeError) return { code: 'offline' }
  return { code: e?.code || 'STREAM_ERROR' }
}

function questionMessage(content: string): PanelMessage {
  return {
    id: `question-${Date.now()}`,
    role: 'user',
    content,
    citations: [],
    steps: [],
    status: 'complete',
    unchecked_numbers: false,
    part_of_data: false,
    left_out: false,
    hidden: false,
    ai: false,
    created_at: new Date().toISOString(),
  }
}

const FREE_TRIES = 5
const FREE_WAIT = 600 // ms

/**
 * Runs `send`; while the API still ends an answer that was just left, waits for
 * it instead of telling the person that one is being written.
 */
async function whenFree(left: boolean, signal: AbortSignal, send: () => Promise<void>) {
  for (let i = 1; ; i++) {
    try {
      return await send()
    } catch (err) {
      const busy = err instanceof AskError && err.code === 'ASSISTANT_ANSWER_RUNNING'
      if (!left || !busy || i === FREE_TRIES || signal.aborted) throw err
      await new Promise((r) => setTimeout(r, FREE_WAIT))
    }
  }
}

/** The person's last question. */
export const lastQuestion = (messages: readonly PanelMessage[]) =>
  messages.findLast((m) => m.role === 'user')?.content ?? ''

/**
 * One conversation: ask, ask again, stop, open an earlier one, start over.
 * Leaving it (another conversation, the page closing) stops the answer being
 * written. `owner` names the person and organization: the open conversation and
 * a question without an answer outlive a reload of the tab for them alone.
 */
export function useAsk(owner: string | null) {
  const [state, setState] = useState<AskState>(EMPTY)
  const abort = useRef<AbortController | null>(null)
  const conversation = useRef<string | null>(null)
  /** The last answer was left: its run may need a moment to end at the API. */
  const letGo = useRef(false)

  useEffect(() => () => abort.current?.abort(), [])

  const keep = useCallback(
    (question: string) => {
      if (owner) writeKept(owner, { conversationId: conversation.current, question })
    },
    [owner]
  )

  const stop = useCallback(() => abort.current?.abort(), [])

  const reset = useCallback(() => {
    abort.current?.abort()
    abort.current = null
    conversation.current = null
    keep('')
    setState(EMPTY)
  }, [keep])

  const open = useCallback(
    async (id: string, question = '') => {
      abort.current?.abort()
      const mine = new AbortController()
      abort.current = mine
      conversation.current = id
      keep(question)
      setState({ ...EMPTY, conversationId: id, loading: true })
      try {
        const detail = await readConversation(id)
        if (!mine.signal.aborted)
          setState({ ...EMPTY, conversationId: id, messages: detail.messages })
      } catch (err) {
        if (!mine.signal.aborted) {
          conversation.current = null
          keep(question)
          setState({ ...EMPTY, problem: problemOf(err, true) })
        }
      } finally {
        if (abort.current === mine) abort.current = null
      }
    },
    [keep]
  )

  /** The question kept from before a reload; its conversation opens again. */
  const restore = useCallback((): string => {
    const kept = owner ? readKept(owner) : null
    if (kept?.conversationId) void open(kept.conversationId, kept.question)
    return kept?.question ?? ''
  }, [owner, open])

  const send = useCallback(
    async (question: string, context: AskContext = {}) => {
      if (abort.current) return
      const mine = new AbortController()
      abort.current = mine
      const patch = (f: (s: AskState) => Partial<AskState>) => {
        // A newer conversation owns the panel: this one's events are dropped.
        if (abort.current === mine) setState((s) => ({ ...s, ...f(s) }))
      }
      keep(question)
      patch((s) => ({
        messages: [
          ...s.messages.map((m, i) =>
            s.problem && m.role === 'user' && i === s.messages.length - 1
              ? { ...m, problem: s.problem }
              : m
          ),
          questionMessage(question),
        ],
        running: { steps: [] },
        problem: null,
      }))
      let began = false
      const freed = letGo.current
      letGo.current = false
      try {
        let id = conversation.current
        if (!id) {
          id = (await startConversation(question)).id
          if (mine.signal.aborted) return
          conversation.current = id
          keep(question)
          patch(() => ({ conversationId: id }))
        }
        const asked = id
        await whenFree(freed, mine.signal, () =>
          ask(
            asked,
            question,
            context,
            {
              onStep: (step) => {
                began = true
                patch((s) => ({ running: { steps: [...(s.running?.steps ?? []), step] } }))
              },
              onAnswer: (message) => {
                if (message.status === 'complete' || message.status === 'partial') keep('')
                patch((s) => ({ messages: [...s.messages, message] }))
              },
              onEnd: (code, counted) => patch(() => ({ problem: { code, counted } })),
            },
            mine.signal
          )
        )
      } catch (err) {
        const problem = problemOf(err)
        // The connection went while it was written: the provider was asked.
        if (problem.code === 'offline' || problem.code === 'STREAM_ERROR') {
          problem.code = 'offline'
          problem.counted = began
          letGo.current = true
        }
        if (problem.code === 'ASSISTANT_CONVERSATION_GONE' || problem.code === 'NOT_FOUND') {
          problem.code = 'gone'
          conversation.current = null
        }
        if (CLOSING.has(problem.code)) void globalMutate(ASSISTANT_STATUS_URL)
        patch(() => ({ problem: mine.signal.aborted ? { code: 'canceled' } : problem }))
      } finally {
        if (mine.signal.aborted) {
          letGo.current = true
          keep('')
          patch(() => ({ problem: { code: 'canceled' } }))
        }
        patch(() => ({ running: null }))
        if (abort.current === mine) abort.current = null
      }
    },
    [keep]
  )

  return { ...state, send, stop, open, reset, restore }
}
