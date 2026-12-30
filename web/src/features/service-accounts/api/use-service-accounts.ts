/**
 * Service accounts: organization-owned identities for integrations
 * (/api/v1/service-accounts). They never sign in; they act through API keys
 * minted for them, which carry at most what the account holds.
 */

'use client'

import useSWR from 'swr'
import { mutate as globalMutate } from '@/lib/swr-mutate'
import useSWRMutation from 'swr/mutation'
import { get, post, del } from '@/lib/api/client'
import { normalizeApiKeyList } from '@/features/api-keys/lib/normalize-api-key'
import { useTenant } from '@/context/tenant-provider'
import { Permission, usePermissions } from '@/lib/permissions'
import type {
  APIKey,
  CreateAPIKeyRequest,
  CreateAPIKeyResponse,
} from '@/features/api-keys/types/api-key.types'

export const SERVICE_ACCOUNTS_URL = '/api/v1/service-accounts'

export interface ServiceAccount {
  id: string
  name: string
  description?: string
  owner_id?: string
  owner_name?: string
  status: string
  /** Number of API keys the account holds. */
  api_keys: number
  /** The account of an AI: its access is changed on its own page, not here. */
  ai_agent?: boolean
  /** The roles given to the account itself (not through a team). */
  roles?: ServiceAccountRef[]
  /** The active teams the account is in. */
  teams?: ServiceAccountRef[]
  created_at: string
}

export interface ServiceAccountRef {
  id: string
  name: string
}

export interface CreateServiceAccountRequest {
  name: string
  description?: string
}

export function serviceAccountReachUrl(accountId: string): string {
  return `${serviceAccountKeysUrl(accountId)}/reach`
}

export function serviceAccountKeysUrl(accountId: string): string {
  return `${SERVICE_ACCOUNTS_URL}/${encodeURIComponent(accountId)}/api-keys`
}

function revalidateAccounts() {
  return globalMutate(SERVICE_ACCOUNTS_URL)
}

export function useServiceAccounts() {
  const { currentTenant } = useTenant()
  return useSWR<{ data: ServiceAccount[] }>(
    currentTenant ? SERVICE_ACCOUNTS_URL : null,
    (url: string) => get<{ data: ServiceAccount[] }>(url)
  )
}

export function useCreateServiceAccount() {
  return useSWRMutation(
    SERVICE_ACCOUNTS_URL,
    async (url: string, { arg }: { arg: CreateServiceAccountRequest }) => {
      const res = await post<ServiceAccount>(url, arg)
      void revalidateAccounts()
      return res
    }
  )
}

export function useDeleteServiceAccount() {
  return useSWRMutation(SERVICE_ACCOUNTS_URL, async (_url: string, { arg }: { arg: string }) => {
    await del<void>(`${SERVICE_ACCOUNTS_URL}/${encodeURIComponent(arg)}`)
    void revalidateAccounts()
  })
}

/** How many assets the account sees; undefined when unknown or not for this person. */
export function useServiceAccountReach(accountId: string) {
  // The route's own rights: it answers what a new key would read.
  const { can } = usePermissions()
  const mayRead = can(Permission.ServiceAccountsManage) && can(Permission.ApiKeysWrite)
  const { data } = useSWR<{ visible_assets?: number }>(
    mayRead ? serviceAccountReachUrl(accountId) : null,
    (url: string) => get<{ visible_assets?: number }>(url)
  )
  return { count: data?.visible_assets }
}

/**
 * Changes the roles and teams of an account, on the routes that change them for
 * anybody. Each resolves when the account was read again.
 */
export function useServiceAccountAccess(accountId: string) {
  const user = encodeURIComponent(accountId)
  const rolesUrl = `/api/v1/users/${user}/roles`
  const membersUrl = (teamId: string) => `/api/v1/groups/${encodeURIComponent(teamId)}/members`
  const changed = async () => {
    void globalMutate(serviceAccountReachUrl(accountId))
    // Lists that count the holders of a role and the members of a team.
    void globalMutate(
      (key) =>
        typeof key === 'string' &&
        (key.startsWith('/api/v1/groups') || key.startsWith('/api/v1/roles'))
    )
    // The change is stored; a failed read shows on the page, not as a failed change.
    await revalidateAccounts().catch(() => undefined)
  }
  return {
    giveRole: async (roleId: string) => {
      await post<void>(rolesUrl, { role_id: roleId })
      await changed()
    },
    takeRole: async (roleId: string) => {
      await del<void>(`${rolesUrl}/${encodeURIComponent(roleId)}`)
      await changed()
    },
    joinTeam: async (teamId: string) => {
      await post<void>(membersUrl(teamId), { user_id: accountId, role: 'member' })
      await changed()
    },
    leaveTeam: async (teamId: string) => {
      await del<void>(`${membersUrl(teamId)}/${user}`)
      await changed()
    },
  }
}

/** The keys of one service account (null id: nothing is fetched). */
export function useServiceAccountKeys(accountId: string | null) {
  return useSWR<{ data: APIKey[]; total: number }>(
    accountId ? `${serviceAccountKeysUrl(accountId)}?per_page=100` : null,
    (url: string) => get<{ data: APIKey[]; total: number }>(url).then(normalizeApiKeyList)
  )
}

function revalidateKeys(accountId: string) {
  void revalidateAccounts()
  return globalMutate(
    (key) => typeof key === 'string' && key.startsWith(`${serviceAccountKeysUrl(accountId)}?`)
  )
}

export function useCreateServiceAccountKey(accountId: string) {
  return useSWRMutation(
    serviceAccountKeysUrl(accountId),
    async (url: string, { arg }: { arg: CreateAPIKeyRequest }) => {
      const res = await post<CreateAPIKeyResponse>(url, arg)
      void revalidateKeys(accountId)
      return res
    }
  )
}

export function useDeleteServiceAccountKey(accountId: string) {
  return useSWRMutation(
    serviceAccountKeysUrl(accountId),
    async (url: string, { arg }: { arg: string }) => {
      await del<void>(`${url}/${encodeURIComponent(arg)}`)
      void revalidateKeys(accountId)
    }
  )
}
