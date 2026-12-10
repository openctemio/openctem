'use client'

import { ReportProblem } from '@/features/shared/components/report-problem'
import { useEffect } from 'react'
import { Button } from '@/components/ui/button'
import { reportRouteError } from '@/lib/error-reporting'
import { navigateAfterSessionChange } from '@/lib/session-navigation'

interface ErrorProps {
  error: Error & { digest?: string }
  reset: () => void
}

export default function GlobalError({ error, reset }: ErrorProps) {
  useEffect(() => {
    console.error('Global error:', error)
    reportRouteError(error, '/')
  }, [error])

  return (
    <div className="flex min-h-[400px] flex-col items-center justify-center gap-4">
      <div className="text-center">
        <h2 className="text-page">Something went wrong</h2>
        <p className="text-muted-foreground mt-2">
          An unexpected error occurred. Please try again.
        </p>
        {error.digest && (
          <p className="text-muted-foreground mt-1 text-sm">Error ID: {error.digest}</p>
        )}
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        <Button onClick={reset}>Try again</Button>
        <Button variant="outline" onClick={() => navigateAfterSessionChange('/')}>
          Go home
        </Button>
        <ReportProblem error={error} />
      </div>
    </div>
  )
}
