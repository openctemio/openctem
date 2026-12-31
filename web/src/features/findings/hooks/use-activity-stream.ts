/**
 * Real-time Activity Stream Hook
 *
 * Connects to WebSocket for real-time activity updates.
 * Automatically merges new activities with existing data from useFindingActivitiesInfinite.
 */

'use client'

import { useEffect, useState, useCallback, useRef } from 'react'
import { devLog } from '@/lib/logger'
import { useTenant } from '@/context/tenant-provider'
import { useFindingChannel } from '@/hooks/use-websocket'
import { mapActivity } from '../api/use-finding-activities-api'
import type { Activity } from '../types'

// ============================================
// WEBSOCKET EVENT TYPES
// ============================================

/** WebSocket activity event structure from backend */
interface WSActivityEvent {
  type: 'activity_created'
  activity: {
    id: string
    finding_id: string
    tenant_id: string
    activity_type: string
    actor_id?: string
    actor_type: string
    actor_name?: string
    actor_email?: string
    source?: string
    changes?: Record<string, unknown>
    /** Provenance; an AI agent's activity carries `ai` here. */
    source_metadata?: Record<string, unknown>
    created_at: string
  }
}

/** Connection status for UI indicators */
export type ConnectionStatus = 'connecting' | 'connected' | 'disconnected' | 'error' | 'unsupported'

// ============================================
// HOOK
// ============================================

interface UseActivityStreamOptions {
  /** Whether to enable the WebSocket connection */
  enabled?: boolean
  /** Callback when a new activity is received */
  onActivity?: (activity: Activity) => void
  /**
   * Any other event on the finding's channel (e.g. `reactions_updated`).
   * Events other than `activity_created` are never mapped to activities.
   */
  onEvent?: (event: { type: string } & Record<string, unknown>) => void
  /** The channel is live again after a gap: what happened meanwhile was not sent. */
  onResubscribed?: () => void
  /** Callback when connection status changes */
  onStatusChange?: (status: ConnectionStatus) => void
  /** Maximum reconnection attempts before giving up (handled by WebSocket client) */
  maxRetries?: number
  /** Callback when max retries exceeded */
  onMaxRetriesExceeded?: () => void
}

interface UseActivityStreamReturn {
  /** Real-time activities received via WebSocket (newest first) */
  realtimeActivities: Activity[]
  /** Current connection status */
  status: ConnectionStatus
  /** Reconnect to the stream */
  reconnect: () => void
  /** Clear real-time activities */
  clearActivities: () => void
}

/**
 * Hook to connect to real-time activity stream via WebSocket
 *
 * @example
 * ```tsx
 * const { realtimeActivities, status } = useActivityStream(findingId, {
 *   onActivity: (activity) => {
 *     // Optionally trigger SWR mutate to refresh the list
 *     mutateActivities()
 *   }
 * })
 *
 * // Merge with fetched activities (deduplication by ID)
 * const allActivities = useMemo(() => {
 *   const ids = new Set(realtimeActivities.map(a => a.id))
 *   return [
 *     ...realtimeActivities,
 *     ...fetchedActivities.filter(a => !ids.has(a.id))
 *   ]
 * }, [realtimeActivities, fetchedActivities])
 * ```
 */
export function useActivityStream(
  findingId: string | null,
  options: UseActivityStreamOptions = {}
): UseActivityStreamReturn {
  const { enabled = true, onActivity, onStatusChange, onEvent, onResubscribed } = options

  const { currentTenant } = useTenant()

  const [realtimeActivities, setRealtimeActivities] = useState<Activity[]>([])
  const [status, setStatus] = useState<ConnectionStatus>('disconnected')
  const onActivityRef = useRef(onActivity)
  const onStatusChangeRef = useRef(onStatusChange)
  const onEventRef = useRef(onEvent)
  const onResubscribedRef = useRef(onResubscribed)
  /** The finding whose channel was live at least once. */
  const wasLiveRef = useRef<string | null>(null)

  // Keep refs updated
  useEffect(() => {
    onActivityRef.current = onActivity
    onStatusChangeRef.current = onStatusChange
    onEventRef.current = onEvent
    onResubscribedRef.current = onResubscribed
  }, [onActivity, onStatusChange, onEvent, onResubscribed])

  // Handle incoming activity event from WebSocket
  const handleActivityEvent = useCallback((data: WSActivityEvent) => {
    if (!data || data.type !== 'activity_created' || !data.activity) {
      if (data && typeof (data as { type?: unknown }).type === 'string') {
        onEventRef.current?.(data as unknown as { type: string } & Record<string, unknown>)
      }
      return
    }
    try {
      const activity = mapActivity({ ...data.activity, changes: data.activity.changes ?? {} })

      setRealtimeActivities((prev) => {
        // Avoid duplicates
        if (prev.some((a) => a.id === activity.id)) {
          return prev
        }
        // Add to front (newest first)
        return [activity, ...prev]
      })

      onActivityRef.current?.(activity)
    } catch (error) {
      devLog.error('[ActivityStream] Failed to parse activity event:', error)
    }
  }, [])

  // Use WebSocket channel for finding activities
  const { isSubscribed, isRefused } = useFindingChannel<WSActivityEvent>(
    enabled && currentTenant ? findingId : null,
    {
      enabled: enabled && !!currentTenant,
      onData: handleActivityEvent,
    }
  )

  // Update status based on subscription state
  useEffect(() => {
    const newStatus: ConnectionStatus = isSubscribed
      ? 'connected'
      : isRefused
        ? 'error'
        : 'connecting'
    setStatus(newStatus)
    onStatusChangeRef.current?.(newStatus)
    if (!isSubscribed) return
    if (wasLiveRef.current === findingId) onResubscribedRef.current?.()
    wasLiveRef.current = findingId
  }, [isSubscribed, isRefused, findingId])

  // Clear real-time activities
  const clearActivities = useCallback(() => {
    setRealtimeActivities([])
  }, [])

  // Reconnect function (WebSocket client handles reconnection automatically)
  const reconnect = useCallback(() => {
    // WebSocket client handles reconnection automatically
    // This is here for API compatibility
    devLog.log('[ActivityStream] Reconnect requested - WebSocket handles this automatically')
  }, [])

  // Clear activities when finding changes
  useEffect(() => {
    setRealtimeActivities([])
  }, [findingId])

  return {
    realtimeActivities,
    status,
    reconnect,
    clearActivities,
  }
}
