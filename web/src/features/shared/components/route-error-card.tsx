'use client'

import { useEffect, type ReactNode } from 'react'
import { AlertCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import { useTranslation } from '@/context/i18n-provider'
import { isOldTabError, recoverFromError } from '@/lib/deployment-skew'
import { reportRouteError } from '@/lib/error-reporting'
import { ReportProblem } from './report-problem'

interface RouteErrorCardProps {
  /** What the route boundary caught. */
  error: Error & { digest?: string }
  /** Next's `reset`: try the page again. */
  reset: () => void
  /** The route group, for the error report only ("/scoping"); never shown. */
  route: string
  /** A different way back than the browser's (the pentest module goes to its campaigns). */
  back?: { label: string; onBack: () => void }
  /** Extra buttons, after Go back. */
  children?: ReactNode
}

/**
 * The one section error screen of the route boundaries (`error.tsx` of a
 * route group): plain words in the viewer's language, no internal route
 * name, the same buttons everywhere. A request that failed is shown by the
 * page itself with its own Retry; this card only sees a render error or what
 * a tab left open during an upgrade runs into, and says which. Such a tab
 * reloads by itself once (src/lib/deployment-skew.ts).
 */
export function RouteErrorCard({ error, reset, route, back, children }: RouteErrorCardProps) {
  const { t } = useTranslation()
  const staleCode = isOldTabError(error)
  useEffect(() => {
    reportRouteError(error, route, { section: route.replace(/^\//, '') })
    void recoverFromError(error)
  }, [error, route])

  return (
    <div className="flex min-h-[50vh] items-center justify-center p-4">
      <Card className="w-full max-w-md" data-slot="route-error-card">
        <CardHeader className="text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full bg-destructive/10">
            <AlertCircle className="h-6 w-6 text-destructive" aria-hidden />
          </div>
          <CardTitle>{t('errors.routeError.title', 'This page could not be shown')}</CardTitle>
          <CardDescription>
            {staleCode
              ? t(
                  'errors.routeError.staleCode',
                  'This page was updated while it was open. Reload to get the new version.'
                )
              : t(
                  'errors.routeError.body',
                  'Something on this page broke. Your data was not lost. Try again, or report the problem.'
                )}
          </CardDescription>
        </CardHeader>
        <CardContent className="text-center">
          {error.digest && (
            <p className="text-sm text-muted-foreground">
              {t('errors.routeError.id', 'Error ID: {id}', { id: error.digest })}
            </p>
          )}
        </CardContent>
        <CardFooter className="flex flex-wrap justify-center gap-2">
          {staleCode ? (
            <Button onClick={() => window.location.reload()}>
              {t('errors.routeError.reload', 'Reload')}
            </Button>
          ) : (
            <Button onClick={reset}>{t('errors.routeError.retry', 'Try again')}</Button>
          )}
          <Button variant="outline" onClick={back ? back.onBack : () => window.history.back()}>
            {back ? back.label : t('errors.routeError.back', 'Go back')}
          </Button>
          <ReportProblem error={error} />
          {children}
        </CardFooter>
      </Card>
    </div>
  )
}
