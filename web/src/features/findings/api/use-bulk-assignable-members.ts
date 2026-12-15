/**
 * The members who may be assigned every one of several selected findings: the
 * people the server lists for each (GET /api/v1/findings/{id}/assignable),
 * intersected. A bulk assign to someone who cannot read a finding is refused
 * per finding, so the picker lists only the people who can take the lot.
 *
 * At most BULK_ASSIGNABLE_SAMPLE findings of the selection are asked (one
 * request each); a person who can read those but not another finding of a
 * larger selection is still refused by the server, and the result says why.
 */

import useSWR from 'swr'
import { get } from '@/lib/api/client'
import { useCurrentTenantId } from '@/context/tenant-provider'
import { assignableMembersKey, type AssignableMember } from './use-assignable-members'

export const BULK_ASSIGNABLE_SAMPLE = 5
const PER_FINDING = 50

/** The members present in every list, in the first list's order. */
export function intersectMembers(lists: AssignableMember[][]): AssignableMember[] {
  if (lists.length === 0) return []
  const [first, ...rest] = lists
  const ids = rest.map((l) => new Set(l.map((m) => m.user_id)))
  return first.filter((m) => ids.every((s) => s.has(m.user_id)))
}

export function useBulkAssignableMembers(findingIds: string[], enabled: boolean) {
  const tenantId = useCurrentTenantId()
  const sample = findingIds.slice(0, BULK_ASSIGNABLE_SAMPLE)
  const key =
    tenantId && enabled && sample.length > 0 ? ['bulk-assignable', tenantId, ...sample] : null
  const { data, isLoading, error } = useSWR<AssignableMember[]>(
    key,
    async () => {
      const lists = await Promise.all(
        sample.map((id) =>
          get<{ data: AssignableMember[] }>(assignableMembersKey(id, '', PER_FINDING)).then(
            (r) => r.data ?? []
          )
        )
      )
      return intersectMembers(lists)
    },
    { revalidateOnFocus: false, shouldRetryOnError: false }
  )
  return { members: data, isLoading, error }
}
