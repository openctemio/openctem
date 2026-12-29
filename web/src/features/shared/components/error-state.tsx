'use client'

import { subjectText } from '@/lib/subject-text'
import { AlertCircle, ArrowLeft, Copy, RefreshCw, SearchX } from 'lucide-react'
import { toast } from 'sonner'
import { copyToClipboard } from '@/lib/clipboard'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import Link from '@/components/link'
import {
  breadcrumbLabel,
  breadcrumbLabelKey,
  recordLabel,
  recordLabelKey,
} from '@/components/layout/breadcrumb-labels'
import { isIdSegment, recordParentPath } from '@/components/layout/breadcrumb-routes'
import { useTranslation } from '@/context/i18n-provider'
import { accessStateOf, errorDetails } from '@/lib/api/access-state'
import { safeHref } from '@/lib/safe-href'
import { AccessNotice } from './access-notice'
import { EmptyState } from './empty-state'
import { ReportProblem } from './report-problem'

interface ErrorStateProps {
  /** What failed to load, e.g. "SAML configuration". Phrased into "Failed to load {title}". */
  title: string
  /** The caught error; its message is shown when available. */
  error?: unknown
  /** Retry handler — usually the SWR `mutate` for the failed key. */
  onRetry?: () => void
  /**
   * Where a record that is not there leads back to: the list it belongs to
   * (`{ href: '/remediation/tasks', label: 'Back to tasks' }`). Without it, a
   * page whose address names a record leads to the level above that record
   * that has a page, named as the breadcrumb names it, so a dead link is
   * never a dead end.
   */
  back?: { href: string; label: string }
}

/**
 * The way back from a record that is not there: `back`, else the level above
 * it. Read from the address when the 404 is drawn (a failed read renders on
 * the client), so the error state needs no router of its own.
 */
function notFoundBack(
  back: ErrorStateProps['back'],
  t: Translate
): ErrorStateProps['back'] | undefined {
  if (back) return back
  const pathname = typeof window === 'undefined' ? '' : window.location.pathname
  const path = pathname ? recordParentPath(pathname) : undefined
  if (!path) return undefined
  const segments = path.split('/')
  const segment = segments.at(-1) ?? ''
  const key = breadcrumbLabelKey(path, segment)
  const name = isIdSegment(segment)
    ? t(recordLabelKey(segments.at(-2)), recordLabel(segments.at(-2)))
    : key
      ? t(key, breadcrumbLabel(path, segment))
      : breadcrumbLabel(path, segment)
  return { href: path, label: t('common.backTo', 'Back to {name}', { name }) }
}

/**
 * Shown when a read fails. Without it, a failed fetch leaves `data` undefined and
 * the page renders its empty state instead — telling the user "nothing here" when
 * the truth is "we could not find out". That misreads badly on security settings
 * (no SSO configured / no verified domains / no API keys) and can lead an admin to
 * re-create something that already exists, or to save over a config they never saw.
 *
 * Rendered as the destructive Alert, the one error surface in the style contract.
 *
 * A refusal is not a failure: a missing permission says so and who can grant
 * it, a switched-off module says that, a missing two-factor set-up links to it,
 * and none of them offers a Retry that cannot
 * help or shows the raw API message. A record that is not there (404, the
 * usual case: a detail page opened from an old link) says so in plain words,
 * without a Retry that cannot bring it back or the server's English message.
 */
type Translate = ReturnType<typeof useTranslation>['t']

/**
 * The sentence shown under the title. A rate limit, a lost connection and a
 * server failure get our own words: the server's text for them is English-only,
 * often a bare code ("internal") and says nothing about what to do. A refusal
 * the server explains in a sentence (a 4xx with a message) keeps that message.
 * The raw details stay one click away in "Copy diagnostics".
 */
function errorMessage(error: unknown, t: Translate): string {
  const status = (error as { statusCode?: unknown } | undefined)?.statusCode
  if (status === 429) {
    return t('common.rateLimited', 'Too many requests. Try again in a minute.')
  }
  const code = (error as { code?: unknown } | undefined)?.code
  if (
    code === 'NETWORK_ERROR' ||
    (error instanceof TypeError && /fetch|network/i.test(error.message))
  ) {
    // The same sentence as the toast (describeApiError).
    return t('errors.network', 'Could not reach the server. Check your connection and try again.')
  }
  const message = error instanceof Error ? error.message.trim() : ''
  const sentence = /\s/.test(message)
  if (typeof status === 'number' && status >= 500) return serverFailed(t)
  return message && sentence ? message : serverFailed(t)
}

function serverFailed(t: Translate): string {
  return t(
    'common.loadFailedPlain',
    'The server ran into a problem. Nothing was changed. Try again; if it keeps failing, report the problem.'
  )
}

export function ErrorState({ title, error, onRetry, back: backProp }: ErrorStateProps) {
  const { t } = useTranslation()
  const access = accessStateOf(error)
  const requestId = (error as { requestId?: unknown } | undefined)?.requestId
  if (access === 'no_access' || access === 'module_off') {
    return <AccessNotice kind={access} title={title} details={errorDetails(error)} />
  }
  if (access === 'two_factor') {
    return (
      <AccessNotice
        kind="two_factor"
        title={title}
        actions={
          <Button asChild size="sm">
            <Link href="/account/security#two-factor">
              {t('common.twoFactorSetUp', 'Set up two-factor')}
            </Link>
          </Button>
        }
      />
    )
  }
  if ((error as { statusCode?: unknown } | undefined)?.statusCode === 404) {
    const back = notFoundBack(backProp, t)
    return (
      <EmptyState
        icon={SearchX}
        title={t('common.notFoundTitle', "Couldn't find {title}", { title: subjectText(title) })}
        description={t(
          'common.notFoundDescription',
          'It may have been deleted, the link may be out of date, or it may be outside what you can see.'
        )}
        action={
          back && (
            <Button asChild variant="outline" size="sm">
              <Link href={safeHref(back.href) ?? '/'}>
                <ArrowLeft aria-hidden />
                {back.label}
              </Link>
            </Button>
          )
        }
      />
    )
  }
  return (
    <Alert variant="destructive">
      <AlertCircle />
      <AlertTitle>
        {t('common.failedToLoad', "Couldn't load {title}", { title: subjectText(title) })}
      </AlertTitle>
      <AlertDescription>
        <p>{errorMessage(error, t)}</p>
        {/* Ink, not the alert's red: these are ways on, not part of the error text. */}
        <div className="mt-2 flex flex-wrap items-center gap-2 text-foreground">
          {onRetry && (
            <Button variant="outline" size="sm" onClick={onRetry}>
              <RefreshCw className="h-4 w-4" />
              {t('common.retry', 'Retry')}
            </Button>
          )}
          {typeof requestId === 'string' && requestId && (
            // The id is an internal value: the button copies it for a report,
            // it is never printed in the error's text.
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                copyToClipboard(requestId)
                toast.success(t('common.requestIdCopied', 'Request ID copied'))
              }}
            >
              <Copy aria-hidden />
              {t('common.copyRequestId', 'Copy request ID')}
            </Button>
          )}
          {/* One size for every action in the row (Retry and Copy are sm). */}
          <ReportProblem error={error} size="sm" />
        </div>
      </AlertDescription>
    </Alert>
  )
}
