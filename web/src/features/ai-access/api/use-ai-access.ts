'use client'

/**
 * Who can use AI in the organization (API docs: specs/ai-access-list.md):
 * the list with its changes, for whoever chooses them, and the caller's own
 * answer. The server refuses AI to who is not on the list, whatever the
 * console shows.
 */
import { useCallback } from 'react'
import useSWR, { useSWRConfig } from 'swr'

import { AI_CONFIG_ENDPOINT } from '@/features/ai-triage/lib/ai-config'
import { get, patch } from '@/lib/api/client'

export type AIRole = 'use' | 'work'
export type AccessKind = 'person' | 'group'

export interface AccessSubject {
  kind: AccessKind
  id: string
}

export interface AccessEntry extends AccessSubject {
  name: string
  email?: string
  /** Groups: how many members they give AI to. */
  members?: number
  /** False: disabled or switched off, so it gives nobody AI now. */
  active: boolean
  role: AIRole | 'none'
  external?: boolean
  /** The members of the group come from the company directory. */
  directory?: boolean
  added_by?: string
  added_at?: string
  /** People: the groups that also give them AI. */
  through?: { id: string; name: string; role: AIRole }[]
  /** People, on the list: whether their role lets them give findings to AI. */
  can_give_findings?: boolean
  /** People, on the list: their roles, those through a group included. */
  roles?: { id: string; name: string; slug: string; is_system: boolean }[]
}

export interface AccessList {
  data: AccessEntry[]
  total: number
  page: number
  per_page: number
  /** How many could give findings to AI by their role and are not on the list. */
  missing_from_list: number
  /** The most the caller may give; with none they only take away. */
  may: AIRole | 'none'
}

export interface AccessSearch {
  search?: string
  kind?: string
  role?: string
}

export interface OwnAccess {
  role: AIRole | 'none'
  /** May choose who can use AI, themselves included. */
  can_change: boolean
  /** Who can give it, at most three names. */
  ask?: string[]
}

type RecentUsers = { data: { id: string; name: string; email: string }[] }

/** The most people and groups one change takes; the server refuses more. */
export const ACCESS_MAX = 1000

export const AI_ACCESS_URL = '/api/v1/organization/settings/ai/access'
export const OWN_AI_ACCESS_URL = '/api/v1/me/ai-access'

function withQuery(url: string, params: Record<string, string | number | undefined>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, String(v))
  const s = q.toString()
  return s ? `${url}?${s}` : url
}

export function useAccessList(params: AccessSearch & { page: number; per_page: number }) {
  return useSWR<AccessList>(
    withQuery(AI_ACCESS_URL, { ...params }),
    (url: string) => get<AccessList>(url),
    {
      keepPreviousData: true,
    }
  )
}

export function useAccessCandidates(open: boolean, search: string) {
  return useSWR<{ data: AccessEntry[]; total: number }>(
    open ? withQuery(`${AI_ACCESS_URL}/candidates`, { search }) : null,
    (url: string) => get<{ data: AccessEntry[]; total: number }>(url),
    { keepPreviousData: true }
  )
}

/** Who used AI in the last 30 days and cannot now. */
export function useRecentAIUsers(enabled: boolean) {
  return useSWR<RecentUsers>(enabled ? `${AI_ACCESS_URL}/recent-users` : null, (url: string) =>
    get<RecentUsers>(url)
  )
}

type NotListed = RecentUsers & { total: number; holders?: number }

/**
 * Who could give findings to AI by their role and is not on the list; with a role,
 * who holds it and is not on the list, and how many hold it.
 */
export function useNotListed(enabled: boolean, role?: string) {
  return useSWR<NotListed>(
    enabled ? withQuery(`${AI_ACCESS_URL}/not-listed`, { role }) : null,
    (url: string) => get<NotListed>(url)
  )
}

export function useOwnAccess(enabled: boolean) {
  return useSWR<OwnAccess>(enabled ? OWN_AI_ACCESS_URL : null, (url: string) => get<OwnAccess>(url))
}

export type AccessChange =
  | { role: AIRole | 'none'; entries: AccessSubject[] }
  | { role: AIRole | 'none'; matching: AccessSearch; expected: number }

/** Applies one change, all or nothing, and reads again what it changes. */
export function useChangeAccess(): (change: AccessChange) => Promise<number> {
  const { mutate } = useSWRConfig()
  return useCallback(
    async (change) => {
      try {
        return (await patch<{ changed: number }>(AI_ACCESS_URL, change)).changed
      } finally {
        // Also after a refusal: the list on screen is then the wrong one.
        void mutate(
          (key) =>
            typeof key === 'string' &&
            (key.startsWith(AI_ACCESS_URL) || key.startsWith(OWN_AI_ACCESS_URL))
        )
        // Dropped, not only marked old: no page reads the setup again by itself,
        // and it says whether the caller can use AI.
        void mutate(AI_CONFIG_ENDPOINT, undefined, { revalidate: true })
      }
    },
    [mutate]
  )
}
