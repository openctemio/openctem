'use client'

import { useCallback, useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { Sparkles, Loader2, AlertCircle, RotateCcw } from 'lucide-react'
import Link from '@/components/link'
import { toast } from 'sonner'
import { useTranslation } from '@/context/i18n-provider'
import { usePermissionsSafe } from '@/context/permission-provider'
import { Permission } from '@/lib/permissions/constants'
import { ApiClientError } from '@/lib/api/error-handler'
import { cn } from '@/lib/utils'
import { useHasModule } from '@/features/integrations/api/use-tenant-modules'
import { useRequestTriage, useAIConfig } from '../api'
import { useFindingInCheck } from '../hooks/use-finding-in-check'
import { isOpenRun, useLiveTriage } from '../hooks/use-live-triage'
import { triageFailureMessage, triageRequestErrorMessage } from '../lib/messages'
import type { TriageStatus } from '../types'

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
 * AI Triage Button, following its run (see useLiveTriage).
 *
 * This button automatically checks if the tenant has the `ai_triage` module enabled.
 * Module availability is controlled by the `is_active` field in the modules table.
 * If not enabled, the button will not render (returns null).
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
  // The run this page waits for, so that its end is said once.
  const awaitedRef = useRef<string | null>(null)

  // Check if tenant has AI Triage module enabled (module is_active checked by backend)
  const { hasModule: hasAITriageModule, isLoading: isCheckingModule } =
    useHasModule(AI_TRIAGE_MODULE)

  // Check if AI is actually configured (LLM provider set up)
  const { data: aiConfig, isLoading: isLoadingConfig, mutate: mutateConfig } = useAIConfig()
  const isAIAvailable = aiConfig?.isEnabled === true && aiConfig.yourRole !== 'none'

  const { trigger: requestTriage } = useRequestTriage(findingId)

  // How long a run waits says nothing: a waiting run is not stuck, and the
  // server ends one that started and stopped answering.
  const { data: triageResult, mutate } = useLiveTriage(
    // Nothing is read or followed for an organization without the module.
    forceShow || (!isCheckingModule && hasAITriageModule) ? findingId : null,
    initialStatus
  )
  const currentStatus = triageResult?.status ?? initialStatus
  const inCheck = useFindingInCheck(findingId)

  const isTriageInProgress = isOpenRun(currentStatus)
  const isDisabled = disabled || isRequesting || isTriageInProgress

  // Say how a run this page saw waiting ended.
  useEffect(() => {
    const id = triageResult?.id ?? findingId
    if (isOpenRun(currentStatus)) {
      awaitedRef.current = id
      return
    }
    // Known only from the page so far (no run read yet): any end of it counts.
    if (awaitedRef.current !== id && awaitedRef.current !== findingId) return
    if (currentStatus !== 'completed' && currentStatus !== 'failed') return
    awaitedRef.current = null
    // One toast per run, updated in place (queued, then done or failed).
    if (currentStatus === 'completed') {
      toast.success(t('findings.aiTriage.toast.completed', 'AI analysis ready'), {
        id: `triage-${findingId}`,
        description: t(
          'findings.aiTriage.toast.completedDesc',
          'The analysis is on the Overview tab.'
        ),
      })
    } else {
      toast.error(t('findings.aiTriage.toast.failed', 'AI analysis failed'), {
        id: `triage-${findingId}`,
        description: triageFailureMessage(t, triageResult?.errorCode, triageResult?.llmModel),
      })
    }
    onTriageCompleted?.()
  }, [
    currentStatus,
    triageResult?.id,
    triageResult?.errorCode,
    triageResult?.llmModel,
    onTriageCompleted,
    findingId,
    t,
  ])

  const handleClick = useCallback(async () => {
    if (isDisabled) return

    setIsRequesting(true)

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
      } else if (result?.status === 'with_ai') {
        toast.info(
          result.onHold
            ? t('findings.aiTriage.toast.onHold', 'Its AI work is on hold')
            : t('findings.aiTriage.button.alreadyHas', 'AI already has it'),
          { id: `triage-${findingId}` }
        )
        void mutate()
      } else if (result) {
        toast.info(t('findings.aiTriage.toast.queued', 'AI analysis queued'), {
          id: `triage-${findingId}`,
          description: t(
            'findings.aiTriage.toast.queuedDesc',
            'You will be notified here when it is ready.'
          ),
        })
        awaitedRef.current = result.jobId
        onTriageRequested?.()
        // Refresh immediately to get pending status
        mutate()
      }
    } catch (error) {
      const code = error instanceof ApiClientError ? error.code : undefined
      // AI became unavailable since the page loaded: show the new state.
      if (
        code === 'AI_DISABLED' ||
        code === 'AI_PLATFORM_NOT_CONFIGURED' ||
        code === 'AI_ACCESS_REQUIRED'
      ) {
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
    findingId,
    t,
  ])

  const aiIcon = <Sparkles className="h-4 w-4 me-2" />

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
        {aiIcon}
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
      'Ask AI for severity, exploitability and false-positive likelihood; it never closes the finding or lowers its risk by itself.'
    )
  }

  // A plain button: the main action of the page is another one.
  const getButtonStyles = () => {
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

  // A large AI work is to ask about this finding: a press would be a second
  // paid question. Lead to that work, or say that the AI has it.
  if (inCheck?.state && !isTriageInProgress) {
    if (inCheck.check_id && hasPermission(Permission.AITriageRead)) {
      return (
        <Button asChild variant="outline" size={size} className={className}>
          <Link href={`/ai-work/${encodeURIComponent(inCheck.check_id)}`}>
            {aiIcon}
            {t('findings.aiTriage.button.openWork', 'Open AI work')}
          </Link>
        </Button>
      )
    }
    return (
      <Button variant="outline" size={size} className={className} disabled>
        {aiIcon}
        {t('findings.aiTriage.button.inWork', 'AI has it')}
      </Button>
    )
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
