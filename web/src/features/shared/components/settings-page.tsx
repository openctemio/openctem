'use client'

import { isValidElement, type ReactElement, type ReactNode } from 'react'
import { AlertCircle } from 'lucide-react'
import { Main } from '@/components/layout'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { useTranslation } from '@/context/i18n-provider'
import { describeApiError } from '@/lib/api/error-message'
import { PageHeader } from './page-header'
import { PageLead, type PageLeadProps } from './page-lead'
import { PageStack } from './page-stack'
import { ReadOnlyNotice } from './read-only-notice'

export interface SettingsPageProps {
  /** The page title: the only h1, repeated in the phone bar once it scrolls away. */
  title: string
  /** One sentence saying what the page is for. */
  description?: ReactNode
  /**
   * The page's lead row: one short sentence (or the row's parts) under the
   * title. `description` then stands behind its info button and `readOnly`
   * takes the sentence's place, so nothing is added above the sections.
   */
  lead?: string | PageLeadProps
  /** The page's tabs, directly under the title. */
  tabs?: ReactNode
  /** Header actions (at most one primary and two outline buttons). */
  actions?: ReactNode
  /**
   * The caller may read but not change these settings: a notice above the
   * sections. `true` uses the standard sentence; a string replaces it; an
   * element is shown instead of the notice (a message with its own action).
   * The page still disables its own controls.
   */
  readOnly?: boolean | string | ReactElement
  /** `loading`: header and skeleton rows. `error`: the load failed (never show defaults). */
  state?: 'ready' | 'loading' | 'error'
  /** The load error, shown through the shared mapper. */
  error?: unknown
  onRetry?: () => void
  /** Banners between the header and the sections (they keep the column width). */
  banners?: ReactNode
  /** The sections (`SettingsSection framed`, `DangerZone`) and, last, the `SettingsSaveBar`. */
  children?: ReactNode
  className?: string
}

/**
 * The frame of a settings page (web/docs/ui-style-contract.md, "Settings
 * pages"): the title and description, then one column of sections, 16px
 * apart, each divided from the next by a hairline. The page is the form
 * width (`PageStack width="form"`, "Page widths"): one centred column for
 * every page, form or list, whose header, banners and sections share its
 * edges; on a wide main area each section's heading stands beside its rows.
 * A page never sets its own width. Loading, load-failed and view-only look
 * the same on every page.
 */
export function SettingsPage({
  title,
  description,
  lead,
  tabs,
  actions,
  readOnly,
  state = 'ready',
  error,
  onRetry,
  banners,
  children,
  className,
}: SettingsPageProps) {
  const { t } = useTranslation()
  const column = 'flex min-w-0 flex-col gap-section'
  const leadProps = typeof lead === 'string' ? { state: lead } : lead
  const message = state === 'error' && error ? describeApiError(error, t, '').message : ''
  return (
    <Main>
      <PageStack width="form" className={className}>
        {/* The header, the banners and the sections share the column, so the
            header's actions end where the sections end. */}
        <PageHeader title={title} description={leadProps ? undefined : description}>
          {actions}
        </PageHeader>
        {tabs}
        {leadProps && (
          <PageLead
            help={description}
            viewOnly={state === 'ready' && (isValidElement(readOnly) ? true : readOnly)}
            {...leadProps}
          />
        )}
        {state === 'loading' && (
          <div
            data-slot="settings-column"
            className={column}
            aria-busy="true"
            aria-label={t('settings.page.loading', 'Loading {page}', { page: title })}
          >
            {[0, 1, 2].map((i) => (
              <div
                key={i}
                className="flex items-center justify-between gap-8 border-t border-border-subtle py-3.5 first:border-t-0"
              >
                <div className="min-w-0 flex-1 space-y-2">
                  <Skeleton className="h-4 w-48 max-w-full" />
                  <Skeleton className="h-3 w-80 max-w-full" />
                </div>
                <Skeleton className="h-8 w-32" />
              </div>
            ))}
          </div>
        )}
        {state === 'error' && (
          <Alert variant="destructive">
            <AlertCircle aria-hidden />
            <AlertTitle>
              {t('settings.page.loadFailed', "Couldn't load {page}", { page: title })}
            </AlertTitle>
            <AlertDescription>
              <p>
                {message ||
                  t(
                    'settings.page.loadFailedHint',
                    'The server ran into a problem. Nothing was changed.'
                  )}
              </p>
              {onRetry && (
                <Button variant="outline" className="mt-2" onClick={onRetry}>
                  {t('common.retry', 'Retry')}
                </Button>
              )}
            </AlertDescription>
          </Alert>
        )}
        {state === 'ready' && !leadProps && isValidElement(readOnly) && readOnly}
        {state === 'ready' && readOnly && !leadProps && !isValidElement(readOnly) && (
          <ReadOnlyNotice
            reason={
              typeof readOnly === 'string'
                ? readOnly
                : t(
                    'settings.page.viewOnly',
                    'View only. Only owners and administrators can change these settings.'
                  )
            }
          />
        )}
        {/* A banner that renders nothing (no pending transfer) must not leave an
            empty box that takes its own gap. */}
        {state === 'ready' && banners && (
          <div data-slot="settings-banners" className="empty:hidden">
            {banners}
          </div>
        )}
        {state === 'ready' && (
          <div data-slot="settings-column" className={column}>
            {children}
          </div>
        )}
      </PageStack>
    </Main>
  )
}
