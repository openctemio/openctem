/**
 * Connected AI applications and the organization MCP policy (RFC-062).
 * SWR over /api/v1/mcp-access/*; the tenant comes from the session.
 */

'use client'

import useSWR from 'swr'
import { mutate as globalMutate } from '@/lib/swr-mutate'
import { get, post, put, del } from '@/lib/api/client'
import { useTenant } from '@/context/tenant-provider'

export interface McpConnection {
  id: string
  client_name: string
  client_id: string
  client_kind: 'metadata_document' | 'organization' | 'dynamic'
  client_host?: string
  user_id: string
  user_name?: string
  user_email?: string
  scopes: string[]
  created_at: string
  last_used_at?: string
  last_used_ip?: string
  expires_at: string
  /** May read all organization data while its person keeps a full-data role. */
  full_data?: boolean
  /** It reads what its person may read, checked at every call. */
  follows_person?: boolean
  /** Reads descriptions, places and evidence of findings now. */
  finding_details?: boolean
  /** "device": a terminal signed in with a code; "code": through the browser. */
  flow?: 'code' | 'device'
  /** Its person switched on asking before each change. */
  asks_first?: boolean
}

export interface McpConnectionList {
  data: McpConnection[]
  /** What the organization lets AI do with a comment; only in a person's own list. */
  comments?: 'run' | 'ask' | 'never'
  /** What the organization does with a change; only in a person's own list. */
  changes?: 'at_once' | 'ask' | 'read_only'
  /** The newest sign-in the person allowed in the last hour that never arrived; only in their own list. */
  not_received?: { client_name: string; allowed_at: string }
}

export interface McpScopeInfo {
  scope: string
  title: string
  write: boolean
}

export interface McpPolicy {
  enabled: boolean
  any_client: boolean
  client_hosts: string[]
  scopes: string[]
  api_keys_allowed: boolean
  refresh_days: number
  effective_refresh_days: number
  /** Only DPoP-bound tokens (proof of the client key on every request). */
  require_dpop: boolean
  /** Members may sign a terminal in with a code (device authorization grant). */
  device_flow_allowed: boolean
  /** Highest TLP of a pentest campaign sent to AI applications (default amber). */
  max_tlp: 'clear' | 'green' | 'amber' | 'amber_strict' | 'red'
  /**
   * Verified applications may read descriptions, places and evidence of
   * findings when their person agrees. Changed only with setFindingDetails.
   */
  finding_details?: boolean
  finding_details_since?: string
  platform_client_hosts: string[]
  available_scopes: McpScopeInfo[]
}

export type McpPolicyUpdate = Pick<
  McpPolicy,
  | 'enabled'
  | 'any_client'
  | 'client_hosts'
  | 'scopes'
  | 'api_keys_allowed'
  | 'refresh_days'
  | 'require_dpop'
  | 'device_flow_allowed'
  | 'max_tlp'
>

export const MY_CONNECTIONS_URL = '/api/v1/mcp-access/my-connections'
export const ORG_CONNECTIONS_URL = '/api/v1/mcp-access/connections'
export const MCP_POLICY_URL = '/api/v1/mcp-access/settings'

/** The signed-in person's connections in the current organization. */
export function useMyConnections(enabled = true) {
  const { currentTenant } = useTenant()
  return useSWR<McpConnectionList>(
    currentTenant && enabled ? MY_CONNECTIONS_URL : null,
    (url: string) => get<McpConnectionList>(url)
  )
}

/** One read of the person's connections, for a button that asks on demand (no request on page load). */
export function fetchMyConnections(): Promise<McpConnectionList> {
  return get<McpConnectionList>(MY_CONNECTIONS_URL)
}

/** Every connection of the organization (owners and administrators). */
export function useOrgConnections(enabled: boolean) {
  const { currentTenant } = useTenant()
  return useSWR<McpConnectionList>(
    currentTenant && enabled ? ORG_CONNECTIONS_URL : null,
    (url: string) => get<McpConnectionList>(url)
  )
}

/** Ends one of the person's own connections. */
export async function revokeMyConnection(id: string): Promise<void> {
  await del<void>(`${MY_CONNECTIONS_URL}/${encodeURIComponent(id)}`)
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/** Ends any connection of the organization (owners and administrators). */
export async function revokeOrgConnection(id: string): Promise<void> {
  await del<void>(`${ORG_CONNECTIONS_URL}/${encodeURIComponent(id)}`)
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/** Sets one of the person's own connections back to their own data scope. */
export async function scopeMyConnection(id: string): Promise<void> {
  await post<void>(`${MY_CONNECTIONS_URL}/${encodeURIComponent(id)}/scoped`)
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/**
 * Lets one of the person's own narrow connections read everything they may
 * read. Asks for a fresh sign-in; nobody can do it for another person.
 */
export async function readAsMeMyConnection(id: string): Promise<void> {
  await post<void>(`${MY_CONNECTIONS_URL}/${encodeURIComponent(id)}/person-reach`)
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/** Decides whether one of the person's own applications asks before each comment. */
export async function setAskFirst(id: string, ask: boolean): Promise<void> {
  const url = `${MY_CONNECTIONS_URL}/${encodeURIComponent(id)}/ask-first`
  await (ask ? post<void>(url) : del<void>(url))
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/** Sets any connection of the organization back to its person's data scope. */
export async function scopeOrgConnection(id: string): Promise<void> {
  await post<void>(`${ORG_CONNECTIONS_URL}/${encodeURIComponent(id)}/scoped`)
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/** Stops one of the person's own connections from reading details of findings. */
export async function stopMyDetails(id: string): Promise<void> {
  await post<void>(`${MY_CONNECTIONS_URL}/${encodeURIComponent(id)}/without-details`)
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/** The same for any connection of the organization (owners and administrators). */
export async function stopOrgDetails(id: string): Promise<void> {
  await post<void>(`${ORG_CONNECTIONS_URL}/${encodeURIComponent(id)}/without-details`)
  await Promise.all([globalMutate(MY_CONNECTIONS_URL), globalMutate(ORG_CONNECTIONS_URL)])
}

/** Turns on or off that verified applications may read details of findings. */
export async function setFindingDetails(on: boolean): Promise<McpPolicy> {
  const url = `${MCP_POLICY_URL}/finding-details`
  const saved = on ? await post<McpPolicy>(url) : await del<McpPolicy>(url)
  await Promise.all([
    globalMutate(MCP_POLICY_URL, saved, { revalidate: false }),
    globalMutate(MY_CONNECTIONS_URL),
    globalMutate(ORG_CONNECTIONS_URL),
  ])
  return saved
}

export function useMcpPolicy(enabled: boolean) {
  const { currentTenant } = useTenant()
  return useSWR<McpPolicy>(currentTenant && enabled ? MCP_POLICY_URL : null, (url: string) =>
    get<McpPolicy>(url)
  )
}

/** Which ways to connect work, and the address to use; readable by every member. */
export type McpStatus = Pick<
  McpPolicy,
  'enabled' | 'api_keys_allowed' | 'device_flow_allowed' | 'require_dpop'
> & {
  /** The public address applications must use; an older server sends none. */
  address?: string
  /** The internet plainly cannot reach the address. */
  address_internal?: boolean
  sign_in?: 'on' | 'no_https_address'
  /** SHA-256 (hex) of the installation's own certificate authorities. */
  private_ca?: string[] | null
  /** Names of the person's own applications that work on findings only once connected again. */
  to_reconnect?: string[]
}

export function useMcpStatus(enabled: boolean) {
  const { currentTenant } = useTenant()
  return useSWR<McpStatus>(
    currentTenant && enabled ? '/api/v1/mcp-access/status' : null,
    (url: string) => get<McpStatus>(url)
  )
}

/** What an application the signed-in person connects would read. */
export interface McpReach {
  /** Assets of their teams and those they own; absent when not known. */
  visible_assets?: number
  /** Their role reads all organization data. */
  full_data: boolean
}

/** Read only when a person asks how to connect, not with the page. */
export function useMyReach(enabled: boolean) {
  const { currentTenant } = useTenant()
  return useSWR<McpReach>(
    currentTenant && enabled ? '/api/v1/mcp-access/my-reach' : null,
    (url: string) => get<McpReach>(url)
  )
}

export async function updateMcpPolicy(p: McpPolicyUpdate): Promise<McpPolicy> {
  const saved = await put<McpPolicy>(MCP_POLICY_URL, p)
  await globalMutate(MCP_POLICY_URL, saved, { revalidate: false })
  return saved
}

/** The writable fields of a policy read from the server. */
export function policyUpdate(p: McpPolicy): McpPolicyUpdate {
  return {
    enabled: p.enabled,
    any_client: p.any_client,
    client_hosts: p.client_hosts,
    scopes: p.scopes,
    api_keys_allowed: p.api_keys_allowed,
    refresh_days: p.refresh_days,
    require_dpop: p.require_dpop,
    device_flow_allowed: p.device_flow_allowed,
    max_tlp: p.max_tlp,
  }
}

/**
 * Changes some fields of the stored policy and keeps the rest as last read
 * (the API replaces the whole policy).
 */
export function patchMcpPolicy(
  current: McpPolicy,
  patch: Partial<McpPolicyUpdate>
): Promise<McpPolicy> {
  return updateMcpPolicy({ ...policyUpdate(current), ...patch })
}

export interface McpOrgClient {
  id: string
  client_id: string
  name: string
  redirect_uris: string[]
  created_at: string
}

export const ORG_CLIENTS_URL = '/api/v1/mcp-access/clients'

/** Applications the organization registered in advance. */
export function useOrgClients(enabled: boolean) {
  const { currentTenant } = useTenant()
  return useSWR<{ data: McpOrgClient[] }>(
    currentTenant && enabled ? ORG_CLIENTS_URL : null,
    (url: string) => get<{ data: McpOrgClient[] }>(url)
  )
}

export async function createOrgClient(name: string, redirectUris: string[]): Promise<McpOrgClient> {
  const created = await post<McpOrgClient>(ORG_CLIENTS_URL, { name, redirect_uris: redirectUris })
  await globalMutate(ORG_CLIENTS_URL)
  return created
}

export async function deleteOrgClient(id: string): Promise<void> {
  await del<void>(`${ORG_CLIENTS_URL}/${encodeURIComponent(id)}`)
  await Promise.all([
    globalMutate(ORG_CLIENTS_URL),
    globalMutate(ORG_CONNECTIONS_URL),
    globalMutate(MY_CONNECTIONS_URL),
  ])
}
