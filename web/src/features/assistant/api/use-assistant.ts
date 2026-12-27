'use client'

/**
 * The person's own assistant conversations (API: /api/v1/assistant, their
 * signed-in session only; docs: architecture/ai-assistant.md). The API reads
 * with exactly their access and changes nothing.
 */
import useSWR from 'swr'
import useSWRInfinite from 'swr/infinite'

import { useBootstrapPending } from '@/context/bootstrap-provider'
import { useTenant } from '@/context/tenant-provider'
import { del, get, post } from '@/lib/api/client'
import { SWR_REFERENCE } from '@/lib/swr-config'
import { ASSISTANT_STATUS_URL } from '../lib/status-key'
import type {
  AssistantConversation,
  AssistantConversationDetail,
  AssistantConversationPage,
  AssistantStatus,
} from '../types'

const CONVERSATIONS_URL = '/api/v1/assistant/conversations'
export const conversationUrl = (id: string) => `${CONVERSATIONS_URL}/${encodeURIComponent(id)}`

/** Whether the person can ask. The session bootstrap seeds it: no request of its own. */
export function useAssistantStatus() {
  const pending = useBootstrapPending()
  const { currentTenant } = useTenant()
  return useSWR<AssistantStatus>(
    pending || !currentTenant ? null : ASSISTANT_STATUS_URL,
    (url: string) => get<AssistantStatus>(url),
    SWR_REFERENCE
  )
}

export function useConversations(enabled: boolean) {
  return useSWRInfinite<AssistantConversationPage>(
    (index: number, previous: AssistantConversationPage | null) => {
      if (!enabled || (index > 0 && !previous?.next_cursor)) return null
      const cursor = previous?.next_cursor
      return `${CONVERSATIONS_URL}?limit=20${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`
    },
    (url: string) => get<AssistantConversationPage>(url),
    { revalidateFirstPage: true }
  )
}

export const startConversation = (question: string) =>
  post<AssistantConversation>(CONVERSATIONS_URL, { question })

/** Always read again: what the person may see of it can have changed. */
export const readConversation = (id: string) =>
  get<AssistantConversationDetail>(conversationUrl(id))

export const deleteConversation = (id: string) => del<void>(conversationUrl(id))
export const deleteAllConversations = () => del<{ deleted: number }>(CONVERSATIONS_URL)
export const cancelAnswer = (id: string) => post<void>(`${conversationUrl(id)}/cancel`, {})
