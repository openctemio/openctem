'use client'

import { useEffect, useState } from 'react'
import { isOldTabError } from '@/lib/deployment-skew'
import { RouteErrorCard } from '@/features/shared/components/route-error-card'

interface ErrorProps {
  error: Error & { digest?: string }
  reset: () => void
}

/**
 * Check if error is a transient/stream error that should auto-retry.
 * These errors typically occur during page transitions when the backend
 * connection is briefly interrupted (e.g. after tenant selection).
 */
function isTransientError(error: Error): boolean {
  // A file of the previous version stays gone: trying again only waits.
  if (isOldTabError(error)) return false
  const message = error.message?.toLowerCase() || ''
  return (
    message.includes('input stream') ||
    message.includes('stream error') ||
    message.includes('fetch failed') ||
    message.includes('network error') ||
    message.includes('failed to fetch') ||
    message.includes('proxy_error') ||
    message.includes('stream_error') ||
    message.includes('unauthorized') ||
    message.includes('401') ||
    message.includes('token') ||
    message.includes('authentication')
  )
}

const MAX_AUTO_RETRIES = 2

export default function DashboardError({ error, reset }: ErrorProps) {
  const [retryCount, setRetryCount] = useState(0)
  const [autoRetrying, setAutoRetrying] = useState(false)

  useEffect(() => {
    // Auto-retry for transient errors (stream errors during page transition)
    if (isTransientError(error) && retryCount < MAX_AUTO_RETRIES) {
      setAutoRetrying(true)
      console.log(
        `[DashboardError] Transient error detected, auto-retrying (${retryCount + 1}/${MAX_AUTO_RETRIES})...`
      )
      const timer = setTimeout(() => {
        setRetryCount((c) => c + 1)
        reset()
      }, 500)
      return () => clearTimeout(timer)
    }

    setAutoRetrying(false)
  }, [error, reset, retryCount])

  // Don't render error UI while auto-retrying transient errors
  if (autoRetrying) {
    return null
  }

  return <RouteErrorCard error={error} reset={reset} route="/dashboard" />
}
