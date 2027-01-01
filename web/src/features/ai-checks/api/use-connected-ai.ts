'use client'

/**
 * The AI applications the signed-in person connected (their own connections
 * only), for a page that has nothing else to say about AI. Read only by the
 * part that shows it, and again every minute while the tab is open.
 */
import { useTenant } from '@/context/tenant-provider'
import {
  MY_CONNECTIONS_URL,
  type McpConnection,
  type McpConnectionList,
} from '@/features/mcp-oauth/api/connections'
import { get } from '@/lib/api/client'
import { useFollow } from '@/lib/api/use-follow'

/** The server writes a connection's last use at most once a minute. */
const EVERY_MS = 60_000

export interface ConnectedApp {
  /** The name the application gave itself: untrusted text. */
  name: string
  /** Nobody verified that name. */
  unverified: boolean
  lastUsedAt?: string
}

const used = (at?: string) => (at ? Date.parse(at) || 0 : 0)

/**
 * One entry per application, however many connections it has (two machines of
 * one application), the last used first. A connection that ran out is none.
 */
export function connectedApps(list: McpConnection[], now = Date.now()): ConnectedApp[] {
  const apps = new Map<string, ConnectedApp>()
  for (const c of list) {
    if (Date.parse(c.expires_at) <= now) continue
    const key = JSON.stringify([c.client_id, c.client_name])
    const app = apps.get(key)
    if (app && used(app.lastUsedAt) >= used(c.last_used_at)) continue
    apps.set(key, {
      name: c.client_name,
      unverified: c.client_kind === 'dynamic',
      lastUsedAt: c.last_used_at,
    })
  }
  return [...apps.values()].sort((a, b) => used(b.lastUsedAt) - used(a.lastUsedAt))
}

export function useConnectedAI() {
  const { currentTenant } = useTenant()
  const { data, error } = useFollow<McpConnectionList>(
    currentTenant ? MY_CONNECTIONS_URL : null,
    get,
    () => EVERY_MS
  )
  return {
    loading: !data && !error,
    failed: !data && !!error,
    apps: connectedApps(data?.data ?? []),
  }
}
