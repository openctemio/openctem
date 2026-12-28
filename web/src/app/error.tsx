'use client'

import { ReportProblem } from '@/features/shared/components/report-problem'
import { useEffect } from 'react'
import { Button } from '@/components/ui/button'
import { useTranslation } from '@/context/i18n-provider'
import { isOldTabError, recoverFromError } from '@/lib/deployment-skew'
import { reportRouteError } from '@/lib/error-reporting'
import { navigateAfterSessionChange } from '@/lib/session-navigation'

interface ErrorProps {
  error: Error & { digest?: string }
  reset: () => void
}

export default function GlobalError({ error, reset }: ErrorProps) {
  const { t } = useTranslation()
  const oldTab = isOldTabError(error)
  useEffect(() => {
    console.error('Global error:', error)
    reportRouteError(error, '/')
    void recoverFromError(error)
  }, [error])

  return (
    <div className="flex min-h-[400px] flex-col items-center justify-center gap-4">
      <div className="text-center">
        <h2 className="text-page">{t('errors.rootError.title', 'Something went wrong')}</h2>
        <p className="text-muted-foreground mt-2">
          {oldTab
            ? t(
                'errors.routeError.staleCode',
                'This page was updated while it was open. Reload to get the new version.'
              )
            : t('errors.rootError.body', 'An unexpected error occurred. Try again.')}
        </p>
        {error.digest && (
          <p className="text-muted-foreground mt-1 text-sm">
            {t('errors.routeError.id', 'Error ID: {id}', { id: error.digest })}
          </p>
        )}
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        <Button onClick={oldTab ? () => window.location.reload() : reset}>
          {oldTab
            ? t('errors.routeError.reload', 'Reload')
            : t('errors.routeError.retry', 'Try again')}
        </Button>
        <Button variant="outline" onClick={() => navigateAfterSessionChange('/')}>
          {t('errors.rootError.home', 'Go to the home page')}
        </Button>
        <ReportProblem error={error} />
      </div>
    </div>
  )
}
