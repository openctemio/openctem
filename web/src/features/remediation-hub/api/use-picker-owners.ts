'use client'

/**
 * The people and teams a task owner picker offers. Somebody who may read the
 * member and team lists picks from them, as before. Somebody who may give work
 * but not read those lists gets the owner candidates the server answers for
 * the task (names only, searched as they type), so the picker is never empty.
 */

import { useEffect, useState } from 'react'
import { useSearchQuery } from '@/hooks/use-search-query'
import { useOwnerNames, type OwnerOption } from './use-owner-names'
import { useOwnerCandidates, type OwnerCandidate, type OwnerCandidates } from './use-owner-access'

export interface PickerScope {
  taskId?: string
  findingIds?: string[]
}

/** The owner the task already has, so that the picker can name it. */
export interface CurrentOwner {
  userId?: string
  userName?: string
  groupId?: string
  groupName?: string
}

const key = (c: OwnerCandidate) => `${c.type}:${c.id}`
const same = (a: OwnerCandidate | undefined, b: OwnerCandidate) =>
  JSON.stringify(a) === JSON.stringify(b)

export function usePickerOwners(scope: PickerScope, open: boolean, current?: CurrentOwner) {
  const names = useOwnerNames(open)
  const [search, setSearch] = useState('')
  const term = useSearchQuery(search).term
  const needUsers = !names.usersState.allowed
  const needGroups = !names.groupsState.allowed
  const searching = needUsers || needGroups
  const ask = open && (!!scope.taskId || !!scope.findingIds?.length)
  const { data: all } = useOwnerCandidates(scope, '', ask)
  const found = useOwnerCandidates(scope, term, ask && searching && term !== '')

  // Everybody answered since the dialog opened: a person picked from a search
  // keeps their name and their gap after the words change.
  const [known, setKnown] = useState<Record<string, OwnerCandidate>>({})
  const shown = term && searching ? found.data : all
  useEffect(() => {
    if (!open) {
      setSearch('')
      setKnown({})
    }
  }, [open])
  useEffect(() => {
    if (!shown) return
    setKnown((prev) => {
      // The same people answered again change nothing: no new render.
      const fresh = shown.candidates.filter((c) => !same(prev[key(c)], c))
      if (fresh.length === 0) return prev
      const next = { ...prev }
      for (const c of fresh) next[key(c)] = c
      return next
    })
  }, [shown])

  const answered = [
    ...(shown?.candidates ?? []),
    ...Object.values(known).filter((c) => !shown?.candidates.some((s) => key(s) === key(c))),
  ]
  const access: OwnerCandidates | undefined = all && { ...all, candidates: answered }

  const options = (type: 'user' | 'team'): OwnerOption[] => {
    const list = (shown?.candidates ?? [])
      .filter((c) => c.type === type)
      .map((c) => ({ id: c.id, name: c.name }))
    const id = type === 'user' ? current?.userId : current?.groupId
    const name = type === 'user' ? current?.userName : current?.groupName
    if (id && name && !list.some((o) => o.id === id)) list.push({ id, name })
    return list
  }
  const state = { allowed: true, loading: !shown && ask, error: !!found.error }

  const viewOnly = new Set(answered.filter((c) => c.view_only).map((c) => c.id))
  const listed = [...names.users].sort(
    (a, b) => Number(viewOnly.has(a.id)) - Number(viewOnly.has(b.id))
  )

  return {
    users: needUsers ? options('user') : listed,
    groups: needGroups ? options('team') : names.groups,
    usersState: needUsers ? state : names.usersState,
    groupsState: needGroups ? state : names.groupsState,
    access,
    /** Set when the words typed are asked of the server, not filtered here. */
    search: searching ? { value: search, onChange: setSearch } : undefined,
    /** The lists themselves cannot be read: the candidates stand in for them. */
    fromCandidates: searching,
  }
}
