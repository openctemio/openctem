'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { Sparkles, Loader2, AlertCircle, RotateCcw } from 'lucide-react'
import { toast } from 'sonner'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissionsSafe } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions/constants'
import { ApiClientError } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'
import { devLog } from '@/lib/logger'
import { useHasModule } from '@/features/integrations/api/use-tenant-modules'
import { useTriageChannel } from '@/hooks/use-websocket'
import { useRequestTriage, useTriageResult, useAIConfig } from '../api'
import { triageFailureMessage, triageRequestErrorMessage } from '../lib/messages'
import { triagePollInterval } from '../lib/poll-interval'
import type { TriageStatus } from '../types'

/** WebSocket triage event structure from backend */
interface WSTriageEvent {
  type: 'triage_pending' | 'triage_started' | 'triage_completed' | 'triage_failed'
  triage: {
    id: string
    finding_id: string
    tenant_id: string
    status: TriageStatus
    /** Failure code of a failed triage (never raw error text). */
    error_code?: string
    /** The model that was asked. */
    llm_model?: string
  }
}

/** Module ID for AI Triage feature */
const AI_TRIAGE_MODULE = 'ai_triage'

interface AITriageButtonProps {
  findingId: string
  currentStatus?: TriageStatus | null
  onTriageRequested?: () => void
  onTriageCompleted?: () => void
  variant?: 'default' | 'outline' | 'ghost' | 'secondary' | 'ai'
  size?: 'default' | 'sm' | 'lg' | 'icon'
  className?: string
  disabled?: boolean
  /** The label after a failure; where the place does not already name AI triage, leave it out. */
  retryLabel?: string
  /** If true, always show button regardless of module access (for testing) */
  forceShow?: boolean
}

/**
 * AI Triage Button with real-time WebSocket updates.
 *
 * This button automatically checks if the tenant has the `ai_triage` module enabled.
 * Module availability is controlled by the `is_active` field in the modules table.
 * If not enabled, the button will not render (returns null).
 *
 * When triage is requested, receives real-time updates via WebSocket channel `triage:{finding_id}`.
 * Falls back to polling if WebSocket is not connected.
 */
export function AITriageButton({
  findingId,
  currentStatus: initialStatus,
  onTriageRequested,
  onTriageCompleted,
  variant = 'outline',
  size = 'default',
  className,
  disabled,
  retryLabel,
  forceShow = false,
}: AITriageButtonProps) {
  const { t } = useTranslation()
  const { hasPermission } = usePermissionsSafe()
  const canTrigger = hasPermission(Permission.AITriageTrigger)
  const [isRequesting, setIsRequesting] = useState(false)
  const [shouldPoll, setShouldPoll] = useState(false)
  const [pollInterval, setPollInterval] = useState(2000)
  const [wsStatus, setWsStatus] = useState<TriageStatus | null>(null)
  const pollCountRef = useRef(0)
  const previousStatusRef = useRef<TriageStatus | null>(null)

  // Check if tenant has AI Triage module enabled (module is_active checked by backend)
  const { hasModule: hasAITriageModule, isLoading: isCheckingModule } =
    useHasModule(AI_TRIAGE_MODULE)

  // Check if AI is actually configured (LLM provider set up)
  const { data: aiConfig, isLoading: isLoadingConfig, mutate: mutateConfig } = useAIConfig()
  const isAIAvailable = aiConfig?.isEnabled === true

  const { trigger: requestTriage } = useRequestTriage(findingId)

  // Subscribe to WebSocket triage channel for real-time updates
  const { isSubscribed: wsConnected } = useTriageChannel<WSTriageEvent>(findingId, {
    enabled: true,
    onData: (event) => {
      // Update status from WebSocket event
      if (event.triage?.finding_id === findingId) {
        const newStatus = event.triage.status
        setWsStatus(newStatus)

        // Show toast for status transitions
        // One toast per run, updated in place (queued, then done or failed).
        if (event.type === 'triage_completed') {
          toast.success(t('findings.aiTriage.toast.completed', 'AI analysis ready'), {
            id: `triage-${findingId}`,
            description: t(
              'findings.aiTriage.toast.completedDesc',
              'The analysis is on the Overview tab.'
            ),
          })
          onTriageCompleted?.()
          setShouldPoll(false)
        } else if (event.type === 'triage_failed') {
          toast.error(t('findings.aiTriage.toast.failed', 'AI analysis failed'), {
            id: `triage-${findingId}`,
            description: triageFailureMessage(t, event.triage.error_code, event.triage.llm_model),
          })
          onTriageCompleted?.()
          setShouldPoll(false)
        }
      }
    },
  })

  // Determine polling refresh interval:
  // - If actively polling (user just clicked) and WebSocket not connected: use poll interval
  // - Otherwise: no auto-refresh (initial fetch only, WebSocket handles updates)
  const refreshInterval = shouldPoll && !wsConnected ? pollInterval : 0

  // Always fetch on mount to get current status, then poll only when needed
  const { data: triageResult, mutate } = useTriageResult(findingId, {
    refreshInterval,
    // Revalidate on mount to get latest status (important for page reload)
    revalidateOnMount: true,
  })

  // Current status: WebSocket > polling result > initial prop. How long it took
  // so far says nothing: a waiting run is not stuck, and the server ends one that
  // started and stopped answering.
  const currentStatus = wsStatus ?? triageResult?.status ?? initialStatus

  // Debug logging for triage status
  useEffect(() => {
    if (triageResult) {
      devLog.log('[AITriageButton] Status:', {
        findingId,
        apiStatus: triageResult.status,
        wsStatus,
        currentStatus,
        createdAt: triageResult.createdAt,
        wsConnected,
      })
    }
  }, [findingId, triageResult, wsStatus, currentStatus, wsConnected])

  const isTriageInProgress = currentStatus === 'pending' || currentStatus === 'processing'
  const isDisabled = disabled || isRequesting || isTriageInProgress

  // Exponential backoff for polling (only when WebSocket not connected)
  useEffect(() => {
    if (!shouldPoll || !isTriageInProgress || wsConnected) {
      pollCountRef.current = 0
      setPollInterval(2000)
      return
    }

    setPollInterval(triagePollInterval(pollCountRef.current, triageResult?.waitSeconds))
    pollCountRef.current += 1
  }, [shouldPoll, isTriageInProgress, triageResult, wsConnected])

  // Detect completion from polling result (fallback when WebSocket not connected)
  useEffect(() => {
    // Skip if WebSocket is connected (it handles notifications)
    if (wsConnected) return

    const prevStatus = previousStatusRef.current
    const isNewCompletion = currentStatus === 'completed' && prevStatus !== 'completed'
    const isNewFailure = currentStatus === 'failed' && prevStatus !== 'failed'

    // Stop polling immediately when triage is done
    if (shouldPoll && (currentStatus === 'completed' || currentStatus === 'failed')) {
      setShouldPoll(false)
    }

    // Notify completion when transitioning TO completed/failed
    // Use toast ID to deduplicate (prevent showing same toast from both WebSocket and polling)
    if (isNewCompletion) {
      if (prevStatus === 'pending' || prevStatus === 'processing') {
        toast.success(t('findings.aiTriage.toast.completed', 'AI analysis ready'), {
          id: `triage-${findingId}`,
          description: t(
            'findings.aiTriage.toast.completedDesc',
            'The analysis is on the Overview tab.'
          ),
        })
      }
      onTriageCompleted?.()
    } else if (isNewFailure) {
      if (prevStatus === 'pending' || prevStatus === 'processing') {
        toast.error(t('findings.aiTriage.toast.failed', 'AI analysis failed'), {
          id: `triage-${findingId}`,
          description: triageFailureMessage(t, triageResult?.errorCode, triageResult?.llmModel),
        })
      }
      onTriageCompleted?.()
    }

    previousStatusRef.current = currentStatus ?? null
  }, [
    currentStatus,
    triageResult?.errorCode,
    triageResult?.llmModel,
    onTriageCompleted,
    shouldPoll,
    wsConnected,
    findingId,
    t,
  ])

  // Start polling when status becomes pending/processing (only if WebSocket not connected)
  useEffect(() => {
    if (isTriageInProgress && !shouldPoll && !wsConnected && findingId) {
      setShouldPoll(true)
    }
    // Stop polling when WebSocket becomes connected
    if (shouldPoll && wsConnected) {
      setShouldPoll(false)
    }
  }, [isTriageInProgress, shouldPoll, wsConnected, findingId])

  // Clear WebSocket status when finding changes
  useEffect(() => {
    setWsStatus(null)
  }, [findingId])

  const handleClick = useCallback(async () => {
    if (isDisabled) return

    setIsRequesting(true)
    // Reset polling state
    pollCountRef.current = 0
    setPollInterval(3000) // Start with 3s interval
    setWsStatus(null) // Clear previous WebSocket status

    try {
      // With a result or a failure on screen the press means "once more", also
      // when nothing changed; otherwise the last result, if there is one, is enough.
      const again = currentStatus === 'completed' || currentStatus === 'failed'
      const result = await requestTriage({ mode: 'quick', again })

      if (result?.unchanged) {
        toast.info(
          t('findings.aiTriage.toast.unchanged', 'Nothing changed since the last analysis'),
          {
            id: `triage-${findingId}`,
            description: t(
              'findings.aiTriage.toast.completedDesc',
              'The analysis is on the Overview tab.'
            ),
          }
        )
        void mutate()
        onTriageCompleted?.()
      } else if (result) {
        toast.info(t('findings.aiTriage.toast.queued', 'AI analysis queued'), {
          id: `triage-${findingId}`,
          description: t(
            'findings.aiTriage.toast.queuedDesc',
            'You will be notified here when it is ready.'
          ),
        })
        // Only start polling if WebSocket is not connected
        if (!wsConnected) {
          setShouldPoll(true)
        }
        previousStatusRef.current = 'pending'
        onTriageRequested?.()
        // Refresh immediately to get pending status
        mutate()
      }
    } catch (error) {
      const code = error instanceof ApiClientError ? error.code : undefined
      // AI became unavailable since the page loaded: show the new state.
      if (code === 'AI_DISABLED' || code === 'AI_PLATFORM_NOT_CONFIGURED') {
        void mutateConfig()
      }
      toast.error(t('findings.aiTriage.toast.notStarted', 'AI analysis did not start'), {
        id: `triage-${findingId}`,
        description:
          triageRequestErrorMessage(t, code) ??
          t('findings.aiTriage.toast.notStartedDesc', 'Try again later.'),
      })
    } finally {
      setIsRequesting(false)
    }
  }, [
    isDisabled,
    currentStatus,
    requestTriage,
    onTriageRequested,
    onTriageCompleted,
    mutate,
    mutateConfig,
    wsConnected,
    findingId,
    t,
  ])

  const getButtonContent = () => {
    if (isRequesting || currentStatus === 'processing') {
      return (
        <>
          <Loader2 className="h-4 w-4 me-2 animate-spin" />
          {t('findings.aiTriage.button.analyzing', 'Analyzing...')}
        </>
      )
    }

    if (currentStatus === 'pending') {
      return (
        <>
          <Loader2 className="h-4 w-4 me-2 animate-spin" />
          {t('findings.aiTriage.button.queued', 'Queued...')}
        </>
      )
    }

    if (currentStatus === 'completed') {
      return (
        <>
          <RotateCcw className="h-4 w-4 me-2" />
          {t('findings.aiTriage.button.reanalyze', 'Re-analyze')}
        </>
      )
    }

    if (currentStatus === 'failed') {
      return (
        <>
          <AlertCircle className="h-4 w-4 me-2" />
          {retryLabel ?? t('findings.aiTriage.button.retry', 'Retry AI triage')}
        </>
      )
    }

    return (
      <>
        <Sparkles className="h-4 w-4 me-2" />
        {t('findings.aiTriage.button.label', 'AI triage')}
      </>
    )
  }

  const getTooltipContent = () => {
    if (currentStatus === 'pending') {
      return t('findings.aiTriage.tooltip.pending', 'The analysis is queued')
    }
    if (currentStatus === 'processing') {
      return t('findings.aiTriage.tooltip.processing', 'AI is analyzing this finding')
    }
    if (currentStatus === 'completed') {
      return t('findings.aiTriage.tooltip.completed', 'Run the analysis again')
    }
    return t(
      'findings.aiTriage.tooltip.idle',
      'Ask AI for a severity assessment, exploitability, false-positive likelihood and remediation steps. A suggestion only: nothing on the finding changes.'
    )
  }

  // Determine button styling based on state and variant
  const getButtonStyles = () => {
    // Use AI gradient style for 'ai' variant or when variant is default/outline and not yet triaged
    const useAIStyle = variant === 'ai' || (variant === 'outline' && !currentStatus)

    if (useAIStyle && !isDisabled) {
      // AI-themed gradient: purple to blue
      return cn(
        'bg-gradient-to-r from-violet-600 to-indigo-600',
        'hover:from-violet-500 hover:to-indigo-500',
        'text-white border-0',
        'shadow-sm hover:shadow-md hover:shadow-violet-500/25',
        'transition-all duration-200',
        className
      )
    }

    if (currentStatus === 'completed') {
      return cn('border-success/50 text-success hover:bg-muted', className)
    }

    if (currentStatus === 'failed') {
      return cn('border-destructive/50 text-destructive hover:bg-muted', className)
    }

    return className
  }

  // Without the permission to run it there is nothing to offer.
  if (!forceShow && !canTrigger) {
    return null
  }

  // Module off: no button at all.
  if (!forceShow && !isCheckingModule && !hasAITriageModule) {
    return null
  }

  // Show nothing while checking module access / AI config (prevents a flash).
  if (!forceShow && (isCheckingModule || isLoadingConfig)) {
    return null
  }

  // Not opted in (or no usable provider): no button. Where AI triage is
  // turned on is explained in Settings > AI, not on every finding.
  if (!forceShow && !isAIAvailable) {
    return null
  }

  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <Button
            variant={variant === 'ai' ? 'default' : variant}
            size={size}
            className={getButtonStyles()}
            onClick={handleClick}
            disabled={isDisabled}
          >
            {getButtonContent()}
          </Button>
        </TooltipTrigger>
        <TooltipContent>
          <p className="max-w-xs">{getTooltipContent()}</p>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  )
}
